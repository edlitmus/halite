// Package migrate audits an existing Salt tree and reports what halostat can
// compile as written, what has to be translated, and what it does not
// support at all.
//
// It produces a report, not a rewritten tree, because a tool that silently
// rewrites a production state tree is not trustworthy. SPEC section 28.5.
//
// The report is meant to run in CI against the existing tree from day one
// of the project, so the compatibility target is measured continuously
// rather than guessed.
package migrate

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/halostat/halostat/internal/config"
	"github.com/halostat/halostat/internal/regexcompat"
	"github.com/halostat/halostat/internal/render"
	"github.com/halostat/halostat/internal/signature"
	"github.com/halostat/halostat/internal/template"
	"github.com/halostat/halostat/internal/value"
	"github.com/halostat/halostat/internal/yaml"
)

// Category names a kind of finding, and is what the effort estimate counts.
type Category string

const (
	// CatRenderer is an SLS file whose renderer pipeline is unsupported.
	CatRenderer Category = "renderer"
	// CatModule is a module or function that does not ship.
	CatModule Category = "module"
	// CatRegex is a pattern using a construct RE2 lacks.
	CatRegex Category = "regex"
	// CatYAML is a duplicate key, a Python tag, a YAML 1.1 coercion, or
	// tab indentation.
	CatYAML Category = "yaml"
	// CatUndefined is a name that would fail under strict undefined.
	CatUndefined Category = "undefined"
	// CatCustomModule is a Python file under _modules/ and friends.
	CatCustomModule Category = "custom_module"
	// CatPillarGrain is a pillar top entry targeting an untrusted grain.
	CatPillarGrain Category = "pillar_grain"
	// CatConfig is a configuration key that needs translation or review.
	CatConfig Category = "config"
	// CatACL is a Salt authorization key. Nothing translates it; the
	// operator rewrites it as `policy` by hand.
	CatACL Category = "acl"
	// CatParse is a file that would not parse at all.
	CatParse Category = "parse"
	// CatState is a state declaration this build cannot run.
	CatState Category = "state"
	// CatSemantics is a declaration that is valid here and means
	// something different from what it meant in Salt.
	//
	// The second category of that kind; `CatPillarGrain` was the first.
	// It exists because the audit's usual question -- "would this run?"
	// -- has the wrong answer for a whole class of difference: these run
	// perfectly, and do something else. `docs/from-salt.md` is the list
	// of them, and every item on that list an audit cannot see is an
	// item whose only reader is somebody who went looking.
	CatSemantics Category = "semantics"
)

// Severity says whether a finding blocks a migration.
type Severity string

const (
	// Blocking means the tree cannot run until it is addressed.
	Blocking Severity = "blocking"
	// Review means it will run but the behaviour may differ.
	Review Severity = "review"
	// Note is informational.
	Note Severity = "note"
)

// Finding is one item in the report.
type Finding struct {
	Category Category
	Severity Severity
	File     string
	Line     int
	Col      int
	// Subject is the construct: a renderer name, a module.function, a
	// regex snippet, a configuration key.
	Subject string
	Msg     string
	// Action is what to do about it.
	Action string
}

func (f Finding) String() string {
	loc := f.File
	if f.Line > 0 {
		loc = fmt.Sprintf("%s:%d", f.File, f.Line)
	}
	s := fmt.Sprintf("%-8s %-14s %s: %s", f.Severity, f.Category, loc, f.Msg)
	if f.Action != "" {
		s += "\n           " + f.Action
	}
	return s
}

// Report is the whole audit.
type Report struct {
	Root string
	// PillarRoot is the tree the audit read pillar from, which may have
	// been found rather than given. Reported, because an audit that
	// silently decided where the pillar was is one whose findings
	// cannot be trusted.
	PillarRoot string
	// Files counted by kind.
	SLSFiles    int
	PillarFiles int
	Findings    []Finding
	// Renderers counts how many files used each renderer pipeline.
	Renderers map[string]int
	// Modules counts every module.function referenced, whether or not it
	// ships.
	Modules map[string]int
	// CustomModules lists the Python extension directories found.
	CustomModules []string
	// PyModules is what each custom Python file declares, with the
	// extension kind its directory maps to. SPEC 24.6 asks the report
	// to carry the signatures, because a list of names and parameters
	// is what turns "port this formula" into a bounded job.
	PyModules []PyModule
	// PyKinds maps a Python file to its extension kind.
	PyKinds map[string]string
	// DefaultShell records that the audit assumed cmd_default_shell, so
	// the report can say the tree depends on it.
	DefaultShell bool
	// ShellLines counts the cmd states whose name reads as a shell line,
	// whether or not they were reported. They are only work to do when
	// `cmd_default_shell` is off, and they are worth counting either
	// way: with it on, the tree depends on the setting staying on.
	ShellLines int
}

// Options control an audit.
type Options struct {
	// Root is the tree to audit.
	Root string
	// PillarRoot is audited with pillar rules if it is separate from Root.
	PillarRoot string
	// ConfigFiles are Salt configuration files to translate.
	ConfigFiles []string
	// Registry is the set of module functions this build ships. An empty
	// registry reports module usage without judging it, which is what the
	// phase 0 skeleton does before the modules exist.
	Registry *signature.Registry
	// StateRegistry is the set of state functions this build ships. A nil
	// registry skips the declaration audit rather than reporting every
	// state as unknown.
	StateRegistry *signature.Registry
	// OrchRegistry is the orchestration step set, and RunnerRegistry the
	// hub runners. Both are consulted only when a declaration is not a
	// node-side state, to tell an orchestration or a reaction apart from
	// a gap: an orchestration SLS is a state file by every syntactic
	// measure, and judging one against the node registry reported
	// `salt.state` as missing from a build that ships it.
	OrchRegistry   *signature.Registry
	RunnerRegistry *signature.Registry
	// DefaultShell says the nodes applying this tree run `cmd.run`
	// through a shell, which is SPEC 15.2's default and Salt's. With it
	// the shell lines a tree carries are not work to do; an estate
	// auditing for the hardened `cmd_default_shell: false` sets this
	// false, and they become the most common thing left to convert.
	DefaultShell bool
	// TrustedGrains is the pillar targeting allowlist to check against.
	// Empty means SPEC section 12.4's default.
	TrustedGrains []string
}

// DefaultTrustedGrains is the allowlist of SPEC section 12.4.
var DefaultTrustedGrains = []string{
	"id", "os", "os_family", "osrelease", "kernel", "cpuarch", "virtual", "fips_mode",
}

// customModuleDirs are the Salt extension directories whose contents
// cannot be ported without conversion. SPEC section 24.6.
var customModuleDirs = []string{
	"_modules", "_states", "_grains", "_beacons", "_returners",
	"_pillar", "_runners", "_renderers", "_utils", "_engines",
	"_proxy", "_output", "_sdb", "_tops", "_queues", "_serializers",
	"_executors", "_thorium", "_tokens", "_wrapper", "_roster", "_matchers",
	"_auth", "_cache", "_fileserver", "_log_handlers", "_wheel",
}

// replacedModules are Salt custom modules this build has a compiled-in
// equivalent for, keyed by the path inside the tree.
//
// Without this the audit tells an operator to write a bridge for a
// module whose job is already done, which is worse than saying nothing:
// it is the first command the migration guide asks them to run, and it
// would send them to build the one thing they do not need. Matched by
// path, because that is all a static audit can honestly match on — the
// finding says to check the file is the usual one rather than asserting
// that it is.
var replacedModules = map[string]struct {
	// What replaces it, and what to turn on.
	Action string
}{
	"_grains/metadata.py": {
		Action: "This is Salt's metadata grain. `cloud_grains: true` on the node collects the same " +
			"`meta-data` and `dynamic` trees, over IMDSv2, plus the flat grains of SPEC 14.1 — so " +
			"`grains.get('meta-data:local-ipv4')` keeps working. Check this file is the usual one, " +
			"then delete it. Note that the built-in never collects the instance's own credentials, " +
			"which Salt's does: see DIVERGENCE 5.78.",
	},
	"_pillar/aws_secrets_manager.py": {
		Action: "This is the AWS Secrets Manager external pillar. The `aws_secrets_manager` extension " +
			"does the same thing — same `aws_secrets` root, same dotted-key nesting, same JSON parsing " +
			"— so `pillar.get('aws_secrets:...')` keeps working. It is an extension rather than " +
			"built in, so it is built and signed first: docs/extensions.md walks through it. Check " +
			"this file is the usual one, then delete it. A failed fetch fails the compilation here " +
			"rather than yielding a partial pillar: see DIVERGENCE 5.78 and 5.79.",
	},
}

// Run audits a tree.
func Run(opts Options) (*Report, error) {
	if opts.Root == "" {
		return nil, fmt.Errorf("migrate: a tree to audit is required")
	}
	rep := &Report{
		Root:         opts.Root,
		Renderers:    map[string]int{},
		Modules:      map[string]int{},
		DefaultShell: opts.DefaultShell,
	}
	trusted := opts.TrustedGrains
	if len(trusted) == 0 {
		trusted = DefaultTrustedGrains
	}

	// A Salt estate usually keeps its pillar beside its states, and the
	// commonest single-repository layout puts it in `pillar/` under the
	// one root. Found rather than required, because the audit used to
	// walk it as part of the state tree: every pillar file was read as
	// a state, and a mapping of hostname to values came back as
	// "beastie.example is not a state function this build ships",
	// marked BLOCKING. A migration tool reporting work that does not
	// exist is worse than one reporting none.
	pillarRoot := opts.PillarRoot
	if pillarRoot == "" {
		if found, ok := conventionalPillarRoot(opts.Root); ok {
			pillarRoot = found
		}
	}
	rep.PillarRoot = pillarRoot

	skip := ""
	if pillarRoot != "" && pillarRoot != opts.Root {
		skip = pillarRoot
	}
	if err := auditTree(rep, opts, opts.Root, false, trusted, skip); err != nil {
		return nil, err
	}
	if pillarRoot != "" && pillarRoot != opts.Root {
		if err := auditTree(rep, opts, pillarRoot, true, trusted, ""); err != nil {
			return nil, err
		}
	}
	for _, cf := range opts.ConfigFiles {
		auditConfig(rep, cf)
	}

	sort.SliceStable(rep.Findings, func(i, j int) bool {
		a, b := rep.Findings[i], rep.Findings[j]
		if a.File != b.File {
			return a.File < b.File
		}
		return a.Line < b.Line
	})
	return rep, nil
}

// conventionalPillarRoot answers with <root>/pillar when it is a
// directory holding at least one .sls, which is the layout a Salt
// estate that keeps one repository uses.
func conventionalPillarRoot(root string) (string, bool) {
	candidate := filepath.Join(root, "pillar")
	info, err := os.Stat(candidate)
	if err != nil || !info.IsDir() {
		return "", false
	}
	entries, err := os.ReadDir(candidate)
	if err != nil {
		return "", false
	}
	for _, e := range entries {
		if !e.IsDir() && filepath.Ext(e.Name()) == ".sls" {
			return candidate, true
		}
	}
	return "", false
}

func auditTree(rep *Report, opts Options, root string, isPillar bool, trusted []string, skipDir string) error {
	return filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)

		if d.IsDir() {
			if skipDir != "" && path == skipDir {
				return filepath.SkipDir
			}
			base := d.Name()
			for _, cd := range customModuleDirs {
				if base == cd {
					auditCustomModuleDir(rep, root, path, rel)
					return filepath.SkipDir
				}
			}
			return nil
		}
		if filepath.Ext(path) != ".sls" {
			return nil
		}

		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if isPillar {
			rep.PillarFiles++
		} else {
			rep.SLSFiles++
		}
		auditSLS(rep, opts, rel, src, isPillar, trusted)
		return nil
	})
}

func auditCustomModuleDir(rep *Report, root, path, rel string) {
	rep.CustomModules = append(rep.CustomModules, rel)
	entries, err := os.ReadDir(path)
	if err != nil {
		return
	}
	dir := filepath.Base(path)
	extKind, portable := KindForDir(dir)
	for _, e := range entries {
		if e.IsDir() || filepath.Ext(e.Name()) != ".py" {
			continue
		}
		file := filepath.ToSlash(filepath.Join(rel, e.Name()))

		// The signatures, which is what SPEC 24.6 asks the report to
		// carry: a list of function names and their parameters is what
		// turns "port this formula" from an unbounded problem into a
		// bounded one.
		src, readErr := os.ReadFile(filepath.Join(path, e.Name()))
		var module PyModule
		if readErr == nil {
			module = ReadPyModule(file, src)
			rep.PyModules = append(rep.PyModules, module)
			if portable {
				if rep.PyKinds == nil {
					rep.PyKinds = map[string]string{}
				}
				rep.PyKinds[file] = extKind
			}
		}

		// A module this build has replaced is not a port. Reported
		// before the bridge advice, and not as blocking, because the
		// work is deleting a file and setting a key.
		if replaced, ok := replacedModules[file]; ok {
			rep.Findings = append(rep.Findings, Finding{
				Category: CatCustomModule,
				Severity: Review,
				File:     file,
				Subject:  dir,
				Msg: fmt.Sprintf("a Python file in %s/ cannot be loaded, and this one does not need to be: "+
					"this build has it", dir),
				Action: replaced.Action,
			})
			continue
		}

		action := "Port it to a signed, pinned, out-of-process bridged extension. " +
			"`migrate --bridge-skeleton <dir>` generates a starting point. SPEC sections 24 and 24.6."
		if !portable {
			// `_utils` is a Python import target rather than an
			// extension point, and generating a bridge for it would be
			// a file nobody could use.
			action = fmt.Sprintf("%s is not an extension point; whatever imports it has to carry "+
				"what it does. SPEC section 24.6.", dir)
		}
		// The directory is named rather than a noun derived from it:
		// TrimPrefix("_modules", "_") is "modules", which read "a
		// Python modules cannot be loaded", and trimming a trailing "s"
		// to fix that turns "_pillar" into "_pilla".
		msg := fmt.Sprintf("a Python file in %s/ cannot be loaded; halostat has no in-process plugin loading",
			dir)
		if len(module.Functions) > 0 {
			msg += fmt.Sprintf(" (%d function(s): %s)",
				len(module.Functions), functionNames(module))
		}
		rep.Findings = append(rep.Findings, Finding{
			Category: CatCustomModule,
			Severity: Blocking,
			File:     file,
			Subject:  dir,
			Msg:      msg,
			Action:   action,
		})
	}
}

// functionNames lists what a Python module exposes, bounded so a module
// with sixty functions does not produce a sixty-name line.
func functionNames(module PyModule) string {
	const most = 8
	names := make([]string, 0, len(module.Functions))
	for _, fn := range module.Functions {
		names = append(names, fn.Name)
	}
	if len(names) <= most {
		return strings.Join(names, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(names[:most], ", "), len(names)-most)
}

// auditSLS checks one file. It renders and parses without executing, which
// is the same path `lint` takes.
func auditSLS(rep *Report, opts Options, rel string, src []byte, isPillar bool, trusted []string) {
	stages, body := render.ParsePipeline(string(src))
	pipeline := strings.Join(stages, "|")
	rep.Renderers[pipeline]++

	for _, stage := range stages {
		info, known := render.Stages[stage]
		switch {
		case !known:
			rep.Findings = append(rep.Findings, Finding{
				Category: CatRenderer, Severity: Blocking, File: rel, Subject: stage,
				Msg:    fmt.Sprintf("unknown renderer %q", stage),
				Action: "The supported set is in SPEC section 10.",
			})
		case info.Support == render.Unsupported:
			rep.Findings = append(rep.Findings, Finding{
				Category: CatRenderer, Severity: Blocking, File: rel, Subject: stage,
				Msg:    fmt.Sprintf("the %s renderer is not supported: %s", stage, info.Note),
				Action: "Rewrite as jinja|yaml, move the logic into a bridged module, or use the exec renderer. SPEC section 28.4.",
			})
		case info.Support == render.Bridged:
			// Blocking rather than review: no build ships the bridge yet,
			// so a file naming one of these does not render. Calling it
			// review said the tree could be applied once the item was
			// "understood", and it cannot be applied at all.
			rep.Findings = append(rep.Findings, Finding{
				Category: CatRenderer, Severity: Blocking, File: rel, Subject: stage,
				Msg: fmt.Sprintf("the %s renderer runs as a bridged extension, and no build ships the bridge yet: %s",
					stage, info.Note),
				Action: "This file will not render. Decrypt the values into the tree, or wait for the bridge. SPEC section 24.",
			})
		}
	}

	auditTemplate(rep, opts, rel, body)
	auditYAMLText(rep, rel, body)
	auditBlackout(rep, rel, src, isPillar)
	// A top file's keys are target expressions, not state IDs.
	if !isPillar && !strings.HasSuffix(rel, "top.sls") {
		auditDeclarations(rep, opts, rel, body)
	}
	if isPillar && strings.HasSuffix(rel, "top.sls") {
		auditPillarTop(rep, rel, body, trusted)
	}
}

// auditTemplate parses the template without rendering it, so that a tree
// referencing pillar values this audit does not have still reports its
// module usage and its regex constructs.
func auditTemplate(rep *Report, opts Options, rel, body string) {
	env := template.NewEnvironment(nil, template.DefaultOptions())
	tpl, err := env.Parse(body, rel)
	if err != nil {
		te, ok := err.(*template.Error)
		f := Finding{Category: CatParse, Severity: Blocking, File: rel, Msg: err.Error()}
		if ok {
			f.Line, f.Col, f.Msg = te.Pos.Line, te.Pos.Col, te.Msg
		}
		rep.Findings = append(rep.Findings, f)
		return
	}

	walkExprs(tpl.Body, func(e template.Expr) {
		auditExpr(rep, opts, rel, e)
	})
	auditUndefined(rep, rel, tpl)
}

// auditExpr records module usage and unsupported regex constructs.
func auditExpr(rep *Report, opts Options, rel string, e template.Expr) {
	switch t := e.(type) {
	case *template.ItemExpr:
		// salt['module.function']
		name, ok := saltDispatchName(t)
		if ok {
			recordModule(rep, opts, rel, name, t.Pos().Line)
		}
	case *template.AttrExpr:
		if name, ok := saltAttrChain(t); ok {
			recordModule(rep, opts, rel, name, t.Pos().Line)
		}
	case *template.FilterExpr:
		if !strings.HasPrefix(t.Name, "regex_") && t.Name != "match" {
			return
		}
		for _, a := range t.Args {
			lit, ok := a.(*template.LiteralExpr)
			if !ok {
				continue
			}
			pattern, ok := lit.Val.(string)
			if !ok {
				continue
			}
			for _, c := range regexcompat.Unsupported(pattern) {
				rep.Findings = append(rep.Findings, Finding{
					Category: CatRegex, Severity: Blocking, File: rel, Line: t.Pos().Line,
					Subject: c.Syntax,
					Msg:     fmt.Sprintf("pattern %q uses %s, which RE2 does not support", pattern, c.Name),
					Action:  c.Workaround + ". SPEC section 10.4.",
				})
			}
		}
	}
}

func recordModule(rep *Report, opts Options, rel, name string, line int) {
	rep.Modules[name]++
	if opts.Registry == nil {
		return
	}
	if opts.Registry.Has(name) {
		return
	}
	rep.Findings = append(rep.Findings, Finding{
		Category: CatModule, Severity: Blocking, File: rel, Line: line, Subject: name,
		Msg:    fmt.Sprintf("%s is not a function this build ships", name),
		Action: "Check the tier table in SPEC section 15, or provide it as a bridged extension.",
	})
}

// saltDispatchName recognises salt['module.function'].
func saltDispatchName(t *template.ItemExpr) (string, bool) {
	name, ok := t.Obj.(*template.NameExpr)
	if !ok || name.Name != "salt" {
		return "", false
	}
	lit, ok := t.Index.(*template.LiteralExpr)
	if !ok {
		return "", false
	}
	s, ok := lit.Val.(string)
	if !ok || !strings.Contains(s, ".") {
		return "", false
	}
	return s, true
}

// saltAttrChain recognises salt.module.function.
func saltAttrChain(t *template.AttrExpr) (string, bool) {
	mid, ok := t.Obj.(*template.AttrExpr)
	if !ok {
		return "", false
	}
	base, ok := mid.Obj.(*template.NameExpr)
	if !ok || base.Name != "salt" {
		return "", false
	}
	return mid.Attr + "." + t.Attr, true
}

// auditYAMLText parses the file with templating stripped, so that the YAML
// hazards are found even when the tree's pillar is not available.
//
// It audits each arm-consistent rendering rather than the whole stripped
// text, because keeping every branch of a conditional at once invents
// duplicate keys the file does not have: a grain-gated pillar file that
// defines `apache:` once per branch has one definition in every rendering
// of it that can exist.
func auditYAMLText(rep *Report, rel, body string) {
	mark := len(rep.Findings)
	for _, stripped := range strippedVariants(body) {
		auditYAMLVariant(rep, rel, stripped)
	}
	dedupeFindings(rep, mark)
}

// auditYAMLVariant audits one rendering of the file.
func auditYAMLVariant(rep *Report, rel, stripped string) {
	opts := yaml.DefaultOptions(rel)
	opts.AllowDuplicateKeys = true // collect them all rather than stopping
	_, warns, err := yaml.Parse([]byte(stripped), opts)

	for _, w := range warns {
		sev, action := Review, ""
		switch w.Kind {
		case yaml.WarnDuplicateKey:
			// PyYAML's silent last-wins is a frequent and invisible cause
			// of a state that does nothing, so this is not a style note.
			sev = Blocking
			action = "Remove one of the two definitions. SPEC section 10.1.2 makes a duplicate key an error."
		case yaml.WarnBool11:
			action = "Quote the value, or set yaml_bool_11 to false once the tree has been audited. SPEC section 10.1.3."
		case yaml.WarnOctalImplicit:
			action = "Quote the value; an unquoted 0644 is read as the decimal 420. SPEC section 10.1.3."
		case yaml.WarnSexagesimal:
			action = "Quote the value; halostat reads it as a string where YAML 1.1 would read a number. SPEC section 10.1.2."
		}
		rep.Findings = append(rep.Findings, Finding{
			Category: CatYAML, Severity: sev, File: rel, Line: w.Pos.Line, Col: w.Pos.Col,
			Subject: w.Kind.String(),
			Msg:     w.Msg,
			Action:  action,
		})
	}
	if err == nil {
		return
	}
	ye, ok := err.(*yaml.Error)
	f := Finding{Category: CatYAML, Severity: Blocking, File: rel, Msg: err.Error()}
	if ok {
		f.Line, f.Col, f.Msg = ye.Pos.Line, ye.Pos.Col, ye.Msg
		if strings.Contains(ye.Msg, "unsupported tag") {
			f.Action = "halostat constructs only the nine types of SPEC section 10.1.1; a Python tag is refused by design."
		}
	}
	// With templating stripped the file may legitimately not parse, so
	// only the hazards this audit is sure about are reported as blocking.
	if !isDefiniteYAMLHazard(f.Msg) {
		return
	}
	rep.Findings = append(rep.Findings, f)
}

func isDefiniteYAMLHazard(msg string) bool {
	for _, s := range []string{
		"duplicate mapping key", "unsupported tag", "tab character used for indentation",
		"cannot be used as a key", "not valid UTF-8",
	} {
		if strings.Contains(msg, s) {
			return true
		}
	}
	return false
}

// stripTemplating blanks out template tags while preserving line and
// column positions, so the YAML pass reports positions that still match
// the file on disk.
func stripTemplating(src string) string {
	out := []byte(src)
	expressions := 0
	blank := func(from, to int) {
		for i := from; i < to && i < len(out); i++ {
			if out[i] != '\n' {
				out[i] = ' '
			}
		}
	}
	for i := 0; i < len(src); i++ {
		var closeTag string
		// An expression yields text and a statement yields nothing, so
		// only the expression leaves a mark. Blanking `{{ sls }} create
		// jail:` to spaces moved the key ten columns to the right, which
		// made the file stop parsing and took every finding in it with
		// the file. A placeholder keeps the key where its author put it.
		placeholder := false
		switch {
		case strings.HasPrefix(src[i:], "{{"):
			closeTag, placeholder = "}}", true
		case strings.HasPrefix(src[i:], "{%"):
			closeTag = "%}"
		case strings.HasPrefix(src[i:], "{#"):
			closeTag = "#}"
		default:
			continue
		}
		end := strings.Index(src[i:], closeTag)
		if end < 0 {
			blank(i, len(src))
			break
		}
		width := end + len(closeTag)
		blank(i, i+width)
		if placeholder {
			// Each expression gets its own token. Two state IDs built
			// from different expressions are different keys, and giving
			// them the same placeholder reported a duplicate key that
			// the file does not have.
			token := "x" + strconv.FormatInt(int64(expressions), 36)
			expressions++
			for j := 0; j < len(token) && i+j < len(out) && j < width; j++ {
				if out[i+j] == '\n' {
					break
				}
				out[i+j] = token[j]
			}
		}
		i += end + len(closeTag) - 1
	}
	return string(out)
}

// maxArmVariants bounds how many renderings of one file are audited. An
// if/elif chain longer than this has its middle arms audited together,
// which is the old behaviour for a shape no real tree has.
const maxArmVariants = 8

// armSpan is one conditional arm's content, as byte offsets into the
// source. Blanking preserves length, so these index the stripped text too.
type armSpan struct{ from, to int }

// strippedVariants returns the renderings of the file to audit: the
// templating-stripped text once per arm of its longest conditional, with
// the arms not being audited blanked out.
//
// A file with no branching yields exactly one rendering, which is the
// whole stripped text.
func strippedVariants(src string) []string {
	base := stripTemplating(src)
	conds := conditionalArms(src)
	most := 0
	for _, arms := range conds {
		if len(arms) > most {
			most = len(arms)
		}
	}
	if most <= 1 {
		return []string{base}
	}
	if most > maxArmVariants {
		most = maxArmVariants
	}
	variants := make([]string, 0, most)
	for k := 0; k < most; k++ {
		buf := []byte(base)
		for _, arms := range conds {
			// A conditional with fewer arms than this rendering's index
			// keeps its last one, so every arm is audited by some
			// rendering and no rendering mixes two arms of one
			// conditional.
			keep := k
			if keep >= len(arms) {
				keep = len(arms) - 1
			}
			for j, a := range arms {
				if j != keep {
					blankSpan(buf, a)
				}
			}
		}
		variants = append(variants, string(buf))
	}
	return variants
}

// blankSpan overwrites an arm with spaces, keeping the newlines so that
// every later line stays where its author put it.
func blankSpan(buf []byte, a armSpan) {
	for i := a.from; i < a.to && i < len(buf); i++ {
		if buf[i] != '\n' {
			buf[i] = ' '
		}
	}
}

// conditionalArms returns the arms of every {% if %} in the source that
// has more than one: the if body, each elif body, and the else body. A
// single-armed if is left out, as keeping its one body can never invent a
// duplicate.
//
// It tracks block nesting because {% else %} also belongs to {% for %} in
// Jinja, and a for-else is not a pair of alternatives: both its body and
// its else can produce keys.
func conditionalArms(src string) [][]armSpan {
	type frame struct {
		kind string
		arms []armSpan
		// open is where the arm currently being read starts.
		open int
	}
	var stack []*frame
	var out [][]armSpan

	popTo := func(kind string) *frame {
		for len(stack) > 0 {
			f := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if f.kind == kind {
				return f
			}
		}
		return nil
	}

	for i := 0; i < len(src); {
		if !strings.HasPrefix(src[i:], "{%") {
			i++
			continue
		}
		end := strings.Index(src[i:], "%}")
		if end < 0 {
			break
		}
		tagEnd := i + end + len("%}")
		switch tagKeyword(src[i+len("{%") : i+end]) {
		case "if":
			stack = append(stack, &frame{kind: "if", open: tagEnd})
		case "for":
			stack = append(stack, &frame{kind: "for", open: tagEnd})
		case "elif", "else":
			if n := len(stack); n > 0 && stack[n-1].kind == "if" {
				f := stack[n-1]
				f.arms = append(f.arms, armSpan{f.open, i})
				f.open = tagEnd
			}
		case "endif":
			if f := popTo("if"); f != nil {
				f.arms = append(f.arms, armSpan{f.open, i})
				if len(f.arms) > 1 {
					out = append(out, f.arms)
				}
			}
		case "endfor":
			popTo("for")
		case "raw":
			// Everything up to {% endraw %} is literal text, so the
			// tags in it are not tags.
			if j := strings.Index(src[tagEnd:], "endraw"); j >= 0 {
				if k := strings.Index(src[tagEnd+j:], "%}"); k >= 0 {
					i = tagEnd + j + k + len("%}")
					continue
				}
			}
		}
		i = tagEnd
	}
	return out
}

// tagKeyword reads the statement a {% %} tag opens, allowing for Jinja's
// whitespace-control dashes.
func tagKeyword(inner string) string {
	inner = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(inner), "-"))
	if i := strings.IndexAny(inner, " \t\r\n("); i >= 0 {
		return inner[:i]
	}
	return inner
}

// dedupeFindings drops findings added after mark that repeat one the
// report already carries. Auditing a file once per conditional arm sees
// everything outside the conditional once per arm, and the report should
// say each of those things once.
func dedupeFindings(rep *Report, mark int) {
	if mark < 0 || mark > len(rep.Findings) {
		return
	}
	seen := make(map[Finding]bool, len(rep.Findings))
	for _, f := range rep.Findings[:mark] {
		seen[f] = true
	}
	kept := rep.Findings[:mark]
	for _, f := range rep.Findings[mark:] {
		if seen[f] {
			continue
		}
		seen[f] = true
		kept = append(kept, f)
	}
	rep.Findings = kept
}

// auditPillarTop reports every pillar top entry targeting a grain that is
// not in the trusted allowlist, so that SPEC section 12.4 can be
// configured deliberately rather than discovered during an incident.
func auditPillarTop(rep *Report, rel, body string, trusted []string) {
	mark := len(rep.Findings)
	for _, stripped := range strippedVariants(body) {
		auditPillarTopVariant(rep, rel, stripped, trusted)
	}
	dedupeFindings(rep, mark)
}

// auditPillarTopVariant reads the targets out of one rendering of the top
// file. A gated top file that opens `base:` in each arm of a conditional
// is not a duplicate key in any rendering of it, and reading the arms
// together made the file fail to parse and took every grain finding in it
// with the file.
func auditPillarTopVariant(rep *Report, rel, stripped string, trusted []string) {
	opts := yaml.DefaultOptions(rel)
	// The YAML pass reports a real duplicate; here the aim is to read as
	// much of the file as it has.
	opts.AllowDuplicateKeys = true
	v, _, err := yaml.Parse([]byte(stripped), opts)
	if err != nil {
		return
	}
	top, ok := v.(*value.Map)
	if !ok {
		return
	}
	trustedSet := map[string]bool{}
	for _, g := range trusted {
		trustedSet[g] = true
	}

	for _, envEntry := range top.Entries() {
		targets, ok := envEntry.Val.(*value.Map)
		if !ok {
			continue
		}
		for _, tgt := range targets.Entries() {
			expr := value.KeyString(tgt.Key)
			grain, isGrainTarget := grainTargetName(expr)
			if !isGrainTarget && matchKindOf(tgt.Val) == "grain" {
				// `- match: grain` names the grain in the expression
				// itself rather than with a G@ sigil, and is the
				// spelling an existing Salt tree actually uses. Looking
				// only for the sigil meant the audit called a tree
				// clean and the first run failed to compile pillar at
				// all, which is the report an operator trusts least
				// once they have seen it be wrong.
				if name, _, ok := strings.Cut(expr, ":"); ok && name != "" {
					grain, isGrainTarget = name, true
				}
			}
			if !isGrainTarget || trustedSet[grain] {
				continue
			}
			// A `node:` path is hub-authoritative and always permitted,
			// as the compiler has it.
			if grain == "node" || strings.HasPrefix(grain, "node:") {
				continue
			}
			rep.Findings = append(rep.Findings, Finding{
				Category: CatPillarGrain, Severity: Review, File: rel,
				Line: tgt.KeyPos.Line, Col: tgt.KeyPos.Col, Subject: grain,
				Msg:    fmt.Sprintf("pillar targets on the grain %q, which a node controls and which is not trusted by default", grain),
				Action: "Add it to pillar_trusted_grains as a recorded decision, or move the attribute to a hub-authoritative node attribute. SPEC section 12.4.",
			})
		}
	}
}

// matchKindOf reads `- match: <kind>` out of a top file target's body,
// which is where a Salt tree says how the expression should be read.
func matchKindOf(body any) string {
	list, ok := body.([]any)
	if !ok {
		return ""
	}
	for _, item := range list {
		m, ok := item.(*value.Map)
		if !ok {
			continue
		}
		if v, ok := m.Get("match"); ok {
			return value.KeyString(v)
		}
	}
	return ""
}

// grainTargetName extracts the grain from a `G@os_family:Debian` or a
// compound expression containing one.
func grainTargetName(expr string) (string, bool) {
	for _, prefix := range []string{"G@", "P@"} {
		i := strings.Index(expr, prefix)
		if i < 0 {
			continue
		}
		rest := expr[i+len(prefix):]
		if j := strings.IndexAny(rest, ":"); j > 0 {
			return rest[:j], true
		}
		if j := strings.IndexAny(rest, " "); j > 0 {
			return rest[:j], true
		}
		return rest, true
	}
	return "", false
}

func auditConfig(rep *Report, path string) {
	role := config.Node
	base := strings.ToLower(filepath.Base(path))
	if strings.Contains(base, "hub") || strings.Contains(base, "master") { // lexicon:allow
		role = config.Hub
	}
	cfg, err := config.Load(role, config.LoadOptions{Path: path, DropInDir: path + ".d"})
	if cfg == nil {
		rep.Findings = append(rep.Findings, Finding{
			Category: CatConfig, Severity: Blocking, File: path,
			Msg: fmt.Sprintf("could not be read: %v", err),
		})
		return
	}
	for _, r := range cfg.Shim.Translated {
		sev := Note
		action := fmt.Sprintf("halostat calls it %q. The compatibility shim is removed in %s.", r.Halostat, config.ShimRemovalVersion)
		cat := CatConfig
		if note := blackoutTranslationNote(r.Salt); note != "" {
			// Review rather than note: the conversion is a rename, but
			// it turns on something Salt never did with this file, and
			// a node that ran everything starts refusing jobs.
			sev, action = Review, action+note
		}
		if r.Halostat == "policy" {
			// This line used to say the key was "Translated into a draft
			// RBAC rule; review it before it is applied." Nothing drafts
			// one, here or anywhere: the report carries no policy, and
			// config.ApplyShim moves every key that maps to `policy` into
			// `legacy_acl`, which config/inert.go records as never
			// consulted. An operator told a draft exists goes looking for
			// it, and one who does not look believes the authorization
			// work is done on a hub whose empty policy grants nothing to
			// anybody. So the action says what happens and what is left
			// to do, and points at the guide's step that does it.
			//
			// Review rather than blocking, as before: the hub starts and
			// runs with the key present, and it is the operator's own
			// policy file, not this key, that decides what is allowed. A
			// translator would be the larger fix and is not this one; a
			// Salt ACL and a halostat rule differ in shape enough (regex
			// targets, `.*` grants that here would include `cmd.run`)
			// that a mechanical one would be a claim of its own.
			sev, cat = Review, CatACL
			action = "Not translated: the compatibility shim keeps it under `legacy_acl`, which is " +
				"never consulted, so it grants nothing. Write the equivalent rules in the `policy` " +
				"file by hand; docs/from-salt.md, Step 2, and SPEC section 23.5."
		}
		rep.Findings = append(rep.Findings, Finding{
			Category: cat, Severity: sev, File: path, Subject: r.Salt,
			Msg:    fmt.Sprintf("configuration key %q is the Salt name", r.Salt),
			Action: action,
		})
	}
	for _, r := range cfg.Shim.Refused {
		rep.Findings = append(rep.Findings, Finding{
			Category: CatConfig, Severity: Blocking, File: path, Subject: r.Salt,
			Msg:    fmt.Sprintf("configuration key %q has no halostat equivalent", r.Salt),
			Action: r.Reason,
		})
	}
	for _, u := range cfg.Shim.Unknown {
		rep.Findings = append(rep.Findings, Finding{
			Category: CatConfig, Severity: Note, File: path, Subject: u,
			Msg:    fmt.Sprintf("configuration key %q is not recognised and would be ignored", u),
			Action: "Confirm it is obsolete, or open an issue if halostat should honour it.",
		})
	}
	auditConfigBlackout(rep, path, cfg)
}

// walkExprs visits every expression in a template body.
func walkExprs(nodes []template.Node, visit func(template.Expr)) {
	var walkExpr func(template.Expr)
	walkExpr = func(e template.Expr) {
		if e == nil {
			return
		}
		visit(e)
		switch t := e.(type) {
		case *template.AttrExpr:
			walkExpr(t.Obj)
		case *template.ItemExpr:
			walkExpr(t.Obj)
			walkExpr(t.Index)
		case *template.SliceExpr:
			walkExpr(t.Obj)
			walkExpr(t.Start)
			walkExpr(t.Stop)
			walkExpr(t.Step)
		case *template.CallExpr:
			walkExpr(t.Fn)
			for _, a := range t.Args {
				walkExpr(a)
			}
			for _, kw := range t.Kwargs {
				walkExpr(kw.Val)
			}
			walkExpr(t.StarArgs)
			walkExpr(t.StarKw)
		case *template.FilterExpr:
			walkExpr(t.Obj)
			for _, a := range t.Args {
				walkExpr(a)
			}
			for _, kw := range t.Kwargs {
				walkExpr(kw.Val)
			}
		case *template.TestExpr:
			walkExpr(t.Obj)
			for _, a := range t.Args {
				walkExpr(a)
			}
		case *template.BinaryExpr:
			walkExpr(t.L)
			walkExpr(t.R)
		case *template.UnaryExpr:
			walkExpr(t.X)
		case *template.CondExpr:
			walkExpr(t.Cond)
			walkExpr(t.True)
			walkExpr(t.False)
		case *template.ListExpr:
			for _, i := range t.Items {
				walkExpr(i)
			}
		case *template.TupleExpr:
			for _, i := range t.Items {
				walkExpr(i)
			}
		case *template.DictExpr:
			for i := range t.Keys {
				walkExpr(t.Keys[i])
				walkExpr(t.Vals[i])
			}
		}
	}

	var walkNodes func([]template.Node)
	walkNodes = func(ns []template.Node) {
		for _, n := range ns {
			switch t := n.(type) {
			case *template.OutputNode:
				walkExpr(t.Expr)
			case *template.IfNode:
				for _, c := range t.Conds {
					walkExpr(c)
				}
				for _, b := range t.Blocks {
					walkNodes(b)
				}
				walkNodes(t.Else)
			case *template.ForNode:
				walkExpr(t.Iter)
				walkExpr(t.Cond)
				walkNodes(t.Body)
				walkNodes(t.Else)
			case *template.SetNode:
				walkExpr(t.Value)
				walkExpr(t.Filter)
				walkNodes(t.Body)
			case *template.MacroNode:
				for _, p := range t.Params {
					walkExpr(p.Default)
				}
				walkNodes(t.Body)
			case *template.CallNode:
				walkExpr(t.Call)
				walkNodes(t.Body)
			case *template.IncludeNode:
				walkExpr(t.Name)
			case *template.ImportNode:
				walkExpr(t.Name)
			case *template.FromImportNode:
				walkExpr(t.Name)
			case *template.ExtendsNode:
				walkExpr(t.Name)
			case *template.BlockNode:
				walkNodes(t.Body)
			case *template.FilterNode:
				walkExpr(t.Filter)
				walkNodes(t.Body)
			case *template.DoNode:
				walkExpr(t.Expr)
			case *template.WithNode:
				for _, v := range t.Values {
					walkExpr(v)
				}
				walkNodes(t.Body)
			case *template.AutoescapeNode:
				walkNodes(t.Body)
			}
		}
	}
	walkNodes(nodes)
}
