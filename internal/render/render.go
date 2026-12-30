// Package render runs an SLS file through its renderer pipeline: a
// template stage followed by a serializer stage, named by a shebang-style
// first line and defaulting to `#!jinja|yaml`.
//
// The reason this is a package rather than two calls at each call site is
// the source map. A YAML error in a heavily templated SLS file must report
// the position in the .sls file the operator wrote, not the position in
// the rendered output. Salt reports the rendered position or nothing at
// all, and diagnosing a templated highstate failure is consequently a
// well-known misery. Fixing it is a stated goal of SPEC section 10.1.4.
package render

import (
	"errors"
	"fmt"
	"path"
	"sort"
	"strconv"
	"strings"

	"github.com/halostat/halostat/internal/redact"
	"github.com/halostat/halostat/internal/template"
	"github.com/halostat/halostat/internal/value"
	"github.com/halostat/halostat/internal/version"
	"github.com/halostat/halostat/internal/yaml"
)

// Support states whether a renderer ships, is bridged, or requires
// migration.
type Support int

const (
	// Supported means the stage is compiled in.
	Supported Support = iota
	// Bridged means the stage runs in a separate process. SPEC section 24.
	Bridged
	// Unsupported means a tree using it must migrate. SPEC section 28.4.
	Unsupported
)

// StageInfo describes one renderer name.
type StageInfo struct {
	Name    string
	Support Support
	// Kind is "template" or "serializer".
	Kind string
	Note string
}

// Stages is the renderer table of SPEC section 10. It backs `lint`, the
// migration report, and the pipeline itself, so that all three agree
// about what is supported.
var Stages = map[string]StageInfo{
	"jinja":     {"jinja", Supported, "template", "the default template stage"},
	"yaml":      {"yaml", Supported, "serializer", "the default serializer stage"},
	"json":      {"json", Supported, "serializer", ""},
	"text":      {"text", Supported, "serializer", "passthrough, no parsing"},
	"gpg":       {"gpg", Supported, "data", "decrypts PGP values through the system gpg binary; SPEC section 12.6"},
	"crypt":     {"crypt", Bridged, "data", "native encrypted pillar; SPEC section 12.5"},
	"exec":      {"exec", Bridged, "template", "delegates to a bridged process; SPEC section 10.3"},
	"mako":      {"mako", Unsupported, "template", "rare in practice; rewrite as jinja"},
	"wempy":     {"wempy", Unsupported, "template", "effectively unused"},
	"genshi":    {"genshi", Unsupported, "template", "effectively unused"},
	"cheetah":   {"cheetah", Unsupported, "template", "effectively unused"},
	"py":        {"py", Unsupported, "serializer", "requires Python; SPEC section 28.4"},
	"pydsl":     {"pydsl", Unsupported, "serializer", "requires Python; SPEC section 28.4"},
	"pyobjects": {"pyobjects", Unsupported, "serializer", "requires Python; SPEC section 28.4"},
	"yamlex":    {"yamlex", Unsupported, "serializer", "Salt-specific; use the state aggregate option"},
	"stateconf": {"stateconf", Unsupported, "serializer", "rare; use include and extend"},
}

// DefaultPipeline is what an SLS file without a shebang line gets.
var DefaultPipeline = []string{"jinja", "yaml"}

// Options configure one render.
type Options struct {
	// File is the path for diagnostics.
	File string
	// SLS is the dotted SLS name, exposed to templates as `sls`.
	SLS string
	// Env is the environment name, exposed as both `env` and `saltenv`.
	Env string
	// PillarEnv is exposed as `pillarenv`.
	PillarEnv string
	// NodeID is exposed as `id`.
	NodeID string
	// JobID seeds the deterministic random source together with NodeID.
	JobID string

	Grains *value.Map
	Pillar *value.Map
	// Config is the effective configuration with secrets redacted,
	// exposed as `opts`.
	Config *value.Map
	// ConfigRefused, when set, binds `opts` and `__opts__` to an
	// undefined value carrying this text instead of Config, so that a
	// template reading the configuration fails, under strict undefined,
	// saying why. Issue 765's planned orchestrations set it: the plan is
	// compiled off the hub, which has no hub configuration to give it, and
	// the hub compiles the same orchestration the same way, so that the
	// two compiles have the same inputs.
	ConfigRefused string

	// Salt is the execution module dispatcher bound to `salt`. On the hub
	// this is the restricted set of SPEC section 25.5.
	Salt template.Dispatcher
	// Loader resolves include, import, and extends.
	Loader template.Loader

	// Undefined selects strict or permissive name resolution.
	Undefined template.UndefinedMode
	// OnUndefined reports each permissive resolution.
	OnUndefined func(name string, pos template.Pos)

	// YAMLBool11 enables YAML 1.1's extra boolean spellings. Default true.
	YAMLBool11 *bool
	// AllowDuplicateKeys downgrades a duplicate mapping key to a warning.
	AllowDuplicateKeys bool
	// Nondeterministic restores Salt's unseeded random behaviour.
	Nondeterministic bool
	// RandomSeed is a template random seed already derived for this
	// render (TemplateRandomSeed). Set by the render sandbox's parent for
	// its child, which holds no key; anyone else leaves it empty.
	RandomSeed string

	// GPG configures the gpg renderer of SPEC section 12.6.
	GPG GPGOptions
	// OnSecret receives every value the gpg renderer decrypts, so that
	// the redactor of SPEC 26.1 knows what it must never print. Nil
	// discards them, which is what a caller with no log wants.
	OnSecret func(string)
	// Secrets is the redactor's set, for the one place a render prints
	// its own output: the numbered window of rendered lines a YAML error
	// carries (Error.Context). The text is scrubbed before it is split
	// into lines, because once it is split no line holds the whole of a
	// secret that spans several -- a PEM used without `|indent` -- and
	// the scrub at the sink matches nothing. Nil scrubs URL credentials
	// alone. Not carried into the render sandbox; its parent rebuilds
	// the error with it. DIVERGENCE 5.574.
	Secrets *redact.Set

	// Renderer is the pipeline a file without a shebang gets. Empty is
	// jinja|yaml. SPEC section 10.
	Renderer []string

	// Extra adds names to the template context, which orchestration and
	// reactor rendering use for `data` and `tag`.
	Extra map[string]any

	// TemplateOptions overrides the engine limits. Zero means defaults.
	TemplateOptions *template.Options
}

// Result is what a render produced.
type Result struct {
	// Value is the parsed data, for a serializer stage.
	Value any
	// Text is the rendered text before the serializer stage ran.
	Text string
	// Pipeline is the stage list that was used.
	Pipeline []string
	// Warnings are lint-level findings that did not stop the render.
	Warnings []Warning
	// Template is the template stage's result, when there was one: the
	// line map from Text back to the file written, for showing the one
	// beside the other. Nil when the render ran in the sandbox, which
	// does not carry it across.
	Template *template.Result
}

// Warning is a diagnostic that did not stop the render.
type Warning struct {
	File string
	Line int
	Col  int
	Msg  string
}

func (w Warning) String() string {
	if w.Line == 0 {
		return fmt.Sprintf("%s: %s", w.File, w.Msg)
	}
	return fmt.Sprintf("%s:%d:%d: %s", w.File, w.Line, w.Col, w.Msg)
}

// errUnknownStage is the one message for a stage the pipeline runner
// reached and cannot run, shared with ApplyDataStages so the two halves
// of a split pipeline refuse in the same words.
func errUnknownStage(file, stage string) error {
	return fmt.Errorf("%s: renderer %q has no implementation in this build", file, stage)
}

// ParsePipeline reads the shebang-style first line and returns the stage
// list and the body with that line removed. A file without one gets the
// default pipeline.
func ParsePipeline(src string) ([]string, string) {
	return ParsePipelineWith(src, nil)
}

// ParsePipelineWith is ParsePipeline with the default a tree configured.
// SPEC section 10 lets `renderer` name the pipeline a file without a
// shebang gets; it was declared, documented, and read by nothing, so a
// tree asking for `jinja|json` got `jinja|yaml`.
func ParsePipelineWith(src string, fallback []string) ([]string, string) {
	if len(fallback) == 0 {
		fallback = DefaultPipeline
	}
	if !strings.HasPrefix(src, "#!") {
		return fallback, src
	}
	line := src
	rest := ""
	if i := strings.IndexByte(src, '\n'); i >= 0 {
		line, rest = src[:i], src[i+1:]
	}
	spec := strings.TrimSpace(line[2:])
	if spec == "" {
		return fallback, rest
	}
	var stages []string
	for _, part := range strings.Split(spec, "|") {
		if p := strings.TrimSpace(part); p != "" {
			stages = append(stages, p)
		}
	}
	if len(stages) == 0 {
		return fallback, rest
	}
	// The body keeps a blank first line so that every subsequent line
	// number still matches the file on disk. A diagnostic that is off by
	// one because of the shebang is exactly the kind of paper cut this
	// package exists to remove.
	return stages, "\n" + rest
}

// checkStages refuses a pipeline this build cannot run, whatever the
// position of the offending stage.
//
// Position matters as much as membership. A template stage transforms
// text and a serializer turns text into data, so a template named after
// a serializer has nothing to work on; a data stage transforms parsed
// data, so one named before a serializer has nothing either. Salt's
// `#!yaml|gpg` is the second kind and is the ordinary spelling for an
// encrypted pillar file.
func checkStages(stages []string, file string) error {
	serialized := false
	for _, stage := range stages {
		info, known := Stages[stage]
		if !known {
			return fmt.Errorf("%s: unknown renderer %q; the supported set is in SPEC section 10", file, stage)
		}
		switch info.Support {
		case Unsupported:
			return fmt.Errorf("%s: the %s renderer is not supported: %s", file, stage, info.Note)
		case Bridged:
			return fmt.Errorf("%s: the %s renderer runs as a bridged extension, which is not available in this build: %s", file, stage, info.Note)
		}
		switch info.Kind {
		case "template":
			if serialized {
				return fmt.Errorf("%s: the %s renderer transforms text and is named after a serializer, which leaves it nothing to transform", file, stage)
			}
		case "serializer":
			if serialized {
				return fmt.Errorf("%s: the pipeline names two serializers; only the first would have anything to parse", file)
			}
			serialized = true
		case "data":
			if !serialized {
				return fmt.Errorf("%s: the %s renderer transforms parsed data and is named before any serializer, which leaves it nothing to transform", file, stage)
			}
		}
	}
	return nil
}

// Render runs a source through its pipeline.
func Render(src []byte, opts Options) (Result, error) {
	stages, body := ParsePipelineWith(string(src), opts.Renderer)
	return RunStages(body, stages, opts)
}

// RunStages runs an explicit pipeline over a body whose shebang line has
// already been removed by ParsePipelineWith.
//
// Split out of Render for the render sandbox of SPEC 25.4, which has to
// run *part* of a pipeline: the template and serializer stages happen in
// the unprivileged child, and the data stages that follow happen in the
// parent, because `gpg` needs a keyring the child deliberately cannot
// reach. Passing the stage list explicitly is what stops the child from
// re-reading the shebang and running the whole thing.
func RunStages(body string, stages []string, opts Options) (Result, error) {
	res := Result{Pipeline: stages}

	// Every stage is checked before any of them runs. A serializer ends
	// the pipeline by returning, so a stage named after one used to be
	// dropped without a word: `#!yaml|gpg` ran yaml, never reached the
	// gpg check, and delivered a pillar whose encrypted values were
	// still ciphertext. Silently rendering a file as something other
	// than what its first line asks for is the worst available outcome.
	if err := checkStages(stages, opts.File); err != nil {
		return res, err
	}

	current := body
	var rendered *template.Result
	serialized := false

	for _, stage := range stages {
		switch stage {
		case "jinja":
			out, err := renderJinja(current, opts, &res)
			if err != nil {
				return res, err
			}
			rendered = out
			current = out.Output
			res.Template = out

		case "yaml":
			res.Text = current
			v, err := parseYAML(current, opts, rendered, &res)
			if err != nil {
				return res, err
			}
			res.Value, serialized = v, true

		case "json":
			res.Text = current
			v, err := parseJSON(current, opts)
			if err != nil {
				return res, err
			}
			res.Value, serialized = v, true

		case "text":
			res.Text = current
			res.Value, serialized = current, true

		case "gpg":
			v, err := decryptGPG(res.Value, body, opts)
			if err != nil {
				return res, fmt.Errorf("%s: %w", opts.File, err)
			}
			res.Value = v

		default:
			return res, errUnknownStage(opts.File, stage)
		}
	}

	if serialized {
		return res, nil
	}
	res.Text = current
	res.Value = current
	return res, nil
}

func renderJinja(src string, opts Options, res *Result) (*template.Result, error) {
	topts := template.DefaultOptions()
	if opts.TemplateOptions != nil {
		topts = *opts.TemplateOptions
	}
	topts.Undefined = opts.Undefined
	topts.Nondeterministic = opts.Nondeterministic
	// The seed is the node and the template, and deliberately not the
	// job. SPEC 10.2.4 says "derived from the node ID and the job ID by
	// default, so that a `test=True` run and the subsequent real run
	// agree" — and those are two jobs, so including the job ID
	// guarantees they disagree (1.6). The node keeps the value varying
	// between machines and the template path between files.
	//
	// Keyed since DIVERGENCE 5.799: the node and the path are names
	// anybody can know, and a seed made of them alone let anybody compute
	// what a template drew. TemplateRandomSeed puts the process's own key
	// in front of them. `random_seed: nondeterministic` still restores
	// Salt's unseeded behaviour for anyone who wants the churn.
	topts.RandomSeed = opts.TemplateRandomSeed()

	collected := []Warning{}
	topts.OnUndefined = func(name string, pos template.Pos) {
		collected = append(collected, Warning{
			File: pos.File, Line: pos.Line, Col: pos.Col,
			Msg: fmt.Sprintf("%s is undefined and resolved to the empty string under permissive mode", name),
		})
		if opts.OnUndefined != nil {
			opts.OnUndefined(name, pos)
		}
	}

	env := template.NewEnvironment(opts.Loader, topts)
	tpl, err := env.Parse(src, opts.File)
	if err != nil {
		return nil, err
	}
	out, err := tpl.Render(buildContext(opts))
	res.Warnings = append(res.Warnings, collected...)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// buildContext assembles the names of SPEC section 10.2.7.
// slsPaths gives Salt's `slspath` and `tplfile`: the directory holding
// the current SLS, relative to the file root, and the file's own path
// within it.
//
// Salt's documentation is one line -- "slspath: directory containing
// current sls (same as tpldir)" -- and the word that carries it is
// *directory*. This returned the SLS name with its dots turned into
// slashes, which is the directory only when the file is an `init.sls`.
// For `base/users/sudo.sls`, whose SLS name is `base.users.sudo`, that
// gave `base/users/sudo`, and the tree's own
// `{% from slspath ~ "/map.jinja" import users %}` went looking for
// `base/users/sudo/map.jinja` rather than `base/users/map.jinja`.
//
// That is the `init.sls` distinction of 5.84 in a second place: an
// `init.sls` *is* its directory, and a plain `.sls` is a file inside
// one. Meeting it twice is the argument for the rule being written down
// once, which is what this is.
//
// `tpldir` is the same value, "." when empty as Salt has it, and
// `slsdotpath`, `slscolonpath` and `sls_path` are its separators
// swapped. `tplpath` stays the full path on disk, which is what Salt
// means by that one.
func slsPaths(sls, file string) (slsPath, tplFile string) {
	base := path.Base(file)
	dotted := strings.ReplaceAll(sls, ".", "/")
	if base == "init.sls" {
		// A package: the SLS name is the directory.
		return dotted, path.Join(dotted, base)
	}
	// A module: the directory is the SLS name without its last part.
	if i := strings.LastIndex(dotted, "/"); i >= 0 {
		slsPath = dotted[:i]
	}
	if base == "." || base == "/" || base == "" {
		base = path.Base(dotted) + ".sls"
	}
	return slsPath, path.Join(slsPath, base)
}

func buildContext(opts Options) map[string]any {
	grains := opts.Grains
	if grains == nil {
		grains = value.NewMap(0)
	}
	pillar := opts.Pillar
	if pillar == nil {
		pillar = value.NewMap(0)
	}
	var config any = opts.Config
	if opts.Config == nil {
		config = value.NewMap(0)
	}
	dunderConfig := config
	if opts.ConfigRefused != "" {
		config = template.Undefined{Name: "opts", Hint: opts.ConfigRefused}
		dunderConfig = template.Undefined{Name: "__opts__", Hint: opts.ConfigRefused}
	}

	slsPath, tplFile := slsPaths(opts.SLS, opts.File)
	tplDir := slsPath
	if tplDir == "" {
		tplDir = "."
	}

	ctx := map[string]any{
		"grains":    grains,
		"pillar":    pillar,
		"opts":      config,
		"env":       opts.Env,
		"saltenv":   opts.Env,
		"pillarenv": opts.PillarEnv,
		"sls":       opts.SLS,
		"id":        opts.NodeID,

		// Path helpers, Salt-compatible. Each of these describes the
		// *directory* holding the current file rather than the file
		// itself; see slsPaths.
		"slspath":      slsPath,
		"slsdotpath":   strings.ReplaceAll(slsPath, "/", "."),
		"slscolonpath": strings.ReplaceAll(slsPath, "/", ":"),
		"sls_path":     strings.ReplaceAll(slsPath, "/", "_"),
		"tplpath":      opts.File,
		"tplfile":      tplFile,
		"tpldir":       tplDir,
		"tpldot":       strings.ReplaceAll(slsPath, "/", "."),

		"halostatversion": version.Version,
		"saltversion":     version.SaltCompat,

		// The dunder names existing trees reach for.
		"__env__":    opts.Env,
		"__sls__":    opts.SLS,
		"__opts__":   dunderConfig,
		"__grains__": grains,
		"__pillar__": pillar,
	}

	if opts.Salt != nil {
		ctx["salt"] = template.NewDispatch(opts.Salt)
	}
	for k, v := range opts.Extra {
		ctx[k] = v
	}
	return ctx
}

// ContextNames is every name a template is given without defining it.
//
// Exported so that the migration audit can tell a name the renderer
// supplies from one nothing defines. Two lists would drift, and each
// name missing from the audit's copy becomes a finding against a tree
// that is fine.
//
// `salt` is included although it is conditional: a tree that calls
// `salt['x.y']` is not making a mistake because this particular audit
// has no dispatcher wired up. Options.Extra is not, being whatever the
// caller adds.
func ContextNames() []string {
	names := make([]string, 0, 24)
	for name := range buildContext(Options{}) {
		names = append(names, name)
	}
	names = append(names, "salt")
	sort.Strings(names)
	return names
}

func parseYAML(src string, opts Options, rendered *template.Result, res *Result) (any, error) {
	yopts := yaml.DefaultOptions(opts.File)
	yopts.Bool11 = true
	if opts.YAMLBool11 != nil {
		yopts.Bool11 = *opts.YAMLBool11
	}
	yopts.AllowDuplicateKeys = opts.AllowDuplicateKeys

	v, warns, err := yaml.Parse([]byte(src), yopts)
	for _, w := range warns {
		res.Warnings = append(res.Warnings, translateWarning(w, rendered, opts.File))
	}
	if err != nil {
		return nil, translateError(err, rendered, src, opts.File, opts.Secrets)
	}
	return v, nil
}

// translateError rewrites a YAML error's position through the template's
// source map, and shows both the line the operator wrote and the line the
// renderer produced.
func translateError(err error, rendered *template.Result, renderedText, file string, secrets *redact.Set) error {
	ye, ok := err.(*yaml.Error)
	if !ok || rendered == nil {
		return err
	}
	if _, found := rendered.MapLine(ye.Pos.Line); !found {
		return err
	}
	return ErrorAt(file, ye, renderedText, rendered, secrets)
}

// ErrorAt is the Error for YAML failure ye in rendered text, whose
// template source map is rendered. It is exported for the render
// sandbox, whose parent is handed these parts by the child and builds
// the error here, so that a sandboxed render and an in-process one are
// scrubbed by one function rather than by two that must agree.
//
// The text is scrubbed of secrets before anything is cut from it,
// keeping its line count (redact.ScrubLines): the window is numbered
// against the text the parser read, so a scrub that joined a secret's
// lines into one placeholder would mark the wrong line. The parser's
// own message and the line it kept are derived from the unscrubbed
// text -- "expected `:` after the mapping key %q" quotes a line of the
// secret -- so they are scrubbed of each line of every multi-line secret
// the text held. The cause is a scrubbed copy, for the same reason: it
// is reachable through errors.As. DIVERGENCE 5.574.
func ErrorAt(file string, ye *yaml.Error, text string, rendered *template.Result, secrets *redact.Set) *Error {
	pos, _ := rendered.MapLine(ye.Pos.Line)
	text, lines := secrets.ScrubLines(text)
	cause := &yaml.Error{Pos: ye.Pos, Msg: lines.Scrub(ye.Msg)}
	if ye.Line != "" {
		cause.Line = lines.Scrub(ye.Line)
	}
	for _, r := range ye.Related {
		cause.Related = append(cause.Related, yaml.Related{Pos: r.Pos, Msg: lines.Scrub(r.Msg)})
	}
	return &Error{
		File:         file,
		SourceLine:   pos.Line,
		SourceCol:    pos.Col,
		RenderedLine: ye.Pos.Line,
		RenderedText: nthLine(text, ye.Pos.Line),
		Context:      RenderedWindow(text, rendered, ye.Pos.Line, ContextLines),
		Msg:          cause.Msg,
		Cause:        cause,
	}
}

// ContextLines is how many rendered lines an error shows either side of
// the one it is about.
//
// One line was not enough. The line a YAML error names is often not the
// line that is wrong: an indentation error is reported on the first line
// that does not fit, and what made it not fit -- a loop that emitted one
// level too deep, a macro whose output carries its own indentation -- is
// the lines above it, which only exist in the rendered output. Salt shows
// the whole rendered file at debug level for this reason, and buries it
// in module loading; three lines either side is usually the whole of the
// story, and `lint --rendered` prints the rest. DIVERGENCE 5.261.
const ContextLines = 3

// RenderedWindow is the rendered output around one line, numbered, with
// the line marked and each line's position in the template beside it, so
// that a line a loop produced can be told from the line it came from.
// rendered may be nil, for a file with no template stage, and then the
// template column is left out.
func RenderedWindow(text string, rendered *template.Result, line, around int) string {
	lines := strings.Split(strings.TrimRight(text, "\n"), "\n")
	if line < 1 || line > len(lines) {
		return ""
	}
	first, last := line-around, line+around
	if first < 1 {
		first = 1
	}
	if last > len(lines) {
		last = len(lines)
	}
	return numberLines(lines, first, last, line, rendered)
}

// NumberedText is the whole of a rendered output, numbered as
// RenderedWindow numbers a part of it, for `lint --rendered`.
func NumberedText(text string, rendered *template.Result) string {
	lines := strings.Split(strings.TrimRight(text, "\n"), "\n")
	return numberLines(lines, 1, len(lines), 0, rendered)
}

func numberLines(lines []string, first, last, mark int, rendered *template.Result) string {
	width := len(strconv.Itoa(last))
	var b strings.Builder
	for n := first; n <= last; n++ {
		marker := "  "
		if n == mark {
			marker = "> "
		}
		if rendered == nil {
			fmt.Fprintf(&b, "%s%*d | %s\n", marker, width, n, lines[n-1])
			continue
		}
		source := ""
		if pos, ok := rendered.MapLine(n); ok {
			source = fmt.Sprintf(" (line %d)", pos.Line)
		}
		fmt.Fprintf(&b, "%s%*d%-12s| %s\n", marker, width, n, source, lines[n-1])
	}
	return strings.TrimRight(b.String(), "\n")
}

func translateWarning(w yaml.Warning, rendered *template.Result, file string) Warning {
	out := Warning{File: file, Line: w.Pos.Line, Col: w.Pos.Col, Msg: w.Msg}
	if rendered == nil {
		return out
	}
	if pos, found := rendered.MapLine(w.Pos.Line); found {
		out.Line, out.Col = pos.Line, pos.Col
	}
	return out
}

// Error is a serializer failure reported at the template position rather
// than the rendered one.
type Error struct {
	File         string
	SourceLine   int
	SourceCol    int
	RenderedLine int
	RenderedText string
	// Context is the rendered output around RenderedLine, numbered and
	// marked (RenderedWindow). Part of the message, so that it reaches
	// wherever the error does -- a state's comment, a log line, the
	// render sandbox's answer, which carries an error as text.
	Context string
	Msg     string
	Cause   error
}

func (e *Error) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s:%d: %s", e.File, e.SourceLine, e.Msg)
	switch {
	case e.Context != "":
		fmt.Fprintf(&b, "\n  rendered output around line %d, with the template line each came from:", e.RenderedLine)
		for _, line := range strings.Split(e.Context, "\n") {
			b.WriteString("\n    " + line)
		}
	case e.RenderedText != "":
		fmt.Fprintf(&b, "\n  rendered line %d was: %s", e.RenderedLine, e.RenderedText)
	}
	return b.String()
}

func (e *Error) Unwrap() error { return e.Cause }

func nthLine(s string, n int) string {
	if n <= 0 {
		return ""
	}
	for i, line := range strings.Split(s, "\n") {
		if i+1 == n {
			return line
		}
	}
	return ""
}

func parseJSON(src string, opts Options) (any, error) {
	v, err := value.DecodeJSON([]byte(src))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", opts.File, err)
	}
	return v, nil
}

// Template renders a source through the template stage alone, with no
// pipeline and no serializer.
//
// A `file.managed` source with `template: jinja` is rendered this way
// rather than through Render, because the file being managed is not an
// SLS file: its first line is content, and reading a `#!` there as a
// renderer pipeline would silently deliver something other than the file.
func Template(src []byte, opts Options) (string, []Warning, error) {
	var res Result
	out, err := renderJinja(string(src), opts, &res)
	if err != nil {
		return "", res.Warnings, err
	}
	return out.Output, res.Warnings, nil
}

// SourceWindow is the template source around a template error, numbered
// and marked, or "" when err is not one or names another file -- an
// error inside an imported file is that file's, and src is not.
//
// A template that does not render has no rendered output to show, so what
// helps is the line the engine stopped at with the lines around it, which
// an editor shows too but a terminal with only the message does not.
func SourceWindow(src []byte, file string, err error) string {
	var te *template.Error
	if !errors.As(err, &te) || te.Pos.Line == 0 {
		return ""
	}
	if te.Pos.File != "" && te.Pos.File != file {
		return ""
	}
	_, body := ParsePipelineWith(string(src), nil)
	offset := strings.Count(string(src), "\n") - strings.Count(body, "\n")
	lines := strings.Split(strings.TrimRight(string(src), "\n"), "\n")
	line := te.Pos.Line + offset
	if line > len(lines) {
		line = len(lines)
	}
	first, last := line-ContextLines, line+ContextLines
	if first < 1 {
		first = 1
	}
	if last > len(lines) {
		last = len(lines)
	}
	return numberLines(lines, first, last, line, nil)
}

// Explain is what `lint` prints after a file's result line, for the
// operator who has to work out what went wrong: the whole rendered output
// when all is set (`--rendered`), and the template source around a
// template error, which has no rendered output to show. A YAML error
// after the template stage carries its own window in its message
// (Error.Context), so it is not repeated here. Both lints call this, so
// that the hub's and the node's say the same thing. DIVERGENCE 5.261.
//
// The rendered output is scrubbed of secrets before it is numbered, as
// an error's window is (ErrorAt): numbered, a secret that spans lines is
// in no line whole, and the lint's own scrub of what this returns would
// match none of it. DIVERGENCE 5.574.
func Explain(src []byte, file string, res Result, err error, all bool, secrets *redact.Set) string {
	var b strings.Builder
	if all {
		if res.Text != "" {
			fmt.Fprintf(&b, "  rendered output of %s (pipeline %s), with the template line each came from:\n",
				file, strings.Join(res.Pipeline, "|"))
			text, _ := secrets.ScrubLines(res.Text)
			indent(&b, NumberedText(text, res.Template))
		} else if err != nil {
			fmt.Fprintf(&b, "  %s did not render, so there is no rendered output to show\n", file)
		}
	}
	if w := SourceWindow(src, file, err); w != "" {
		fmt.Fprintf(&b, "  template source around the error:\n")
		indent(&b, w)
	}
	return strings.TrimRight(b.String(), "\n")
}

func indent(b *strings.Builder, block string) {
	for _, line := range strings.Split(block, "\n") {
		b.WriteString("    " + line + "\n")
	}
}
