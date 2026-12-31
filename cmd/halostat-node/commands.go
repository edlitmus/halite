package main

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/halostat/halostat/internal/cli"
	"github.com/halostat/halostat/internal/config"
	"github.com/halostat/halostat/internal/exec"
	hlog "github.com/halostat/halostat/internal/log"
	"github.com/halostat/halostat/internal/redact"
	"github.com/halostat/halostat/internal/render"
	"github.com/halostat/halostat/internal/runner"
	"github.com/halostat/halostat/internal/state"
	"github.com/halostat/halostat/internal/tracing"
	"github.com/halostat/halostat/internal/value"
	"github.com/halostat/halostat/internal/yaml"
)

// runCall is `halostat-node call <module.function> [args...]`, the old
// salt-call.
//
// `state.apply` and its neighbours are recognised here as well as under
// the `state` subcommand, because that is the spelling operator muscle
// memory has.
func runCall(args *cli.Args) int {
	if len(args.Positional) == 0 {
		cli.Usagef("call needs a module.function")
	}
	fn := args.Positional[0]
	rest := args.Positional[1:]

	if module, _, ok := strings.Cut(fn, "."); ok && module == "state" {
		return runStateFunction(args, strings.TrimPrefix(fn, "state."), rest)
	}

	n := setup(args)
	n.useHubIfConfigured(args)
	// A pillar that will not compile does not end the invocation here.
	// `halostat-node call test.ping` is what an operator types when they
	// think a node is broken, and refusing to answer it because the
	// pillar tree is the broken thing is the least useful moment to go
	// silent. The error travels on the context and surfaces at the
	// functions that read pillar.
	p, pillarErr := n.compilePillarOrErr()
	if pillarErr != nil {
		p = value.NewMap(0)
	}
	ctx := n.context(p)
	ctx.PillarErr = pillarErr

	positional := make([]any, len(rest))
	for i, a := range rest {
		positional[i] = a
	}
	kwargs := args.Kwargs
	if n.legacyArgs(args) {
		positional, kwargs = coerceLegacyArgs(n.log, positional, kwargs)
	}
	out, err := n.registry.Exec.CallPositional(ctx, fn, positional, kwargs)
	if err != nil {
		cli.Fatalf("%v", err)
	}
	n.out(value.MapOf(n.nodeID, out))
	return 0
}

// applyStateKwargs reads the key=value arguments of `state <fn>` and
// `call state.<fn>`, which used to be parsed and then dropped.
//
// Dropped is the word. `test=True` is how Salt spells a dry run, the CLI
// parser recognised it as a boolean for exactly that reason, and the
// state path never looked at Kwargs -- so `halostat-node state sls web
// test=True` applied web for real, with no word about the argument it
// had discarded. It was found when that command started a `brew install`
// on a Mac (DIVERGENCE 5.192). A dry run that is silently a real one is
// the worst failure a configuration manager has, because the operator
// typed the precaution.
//
// `test` follows the rule the hub's jobs already follow (execute.go): it
// can turn test mode on and never off, so that a node configured with
// `test: true` -- SPEC 28.6's read-only posture, beside a Salt agent --
// is not talked out of it from a command line. `test=False` where test
// mode is already on is refused rather than quietly overruled: Salt
// would run for real there, and staying dry without saying so would
// surprise in the other direction.
//
// Every other key is refused by name. `saltenv=`, `pillar=`, `exclude=`
// and the rest were dropped exactly as `test=` was, so a run could differ
// from what was typed in ways nothing reported. Refusing turns that into
// an error before anything is compiled, and a key this learns to read
// later moves out of the refusal rather than out of silence.
func applyStateKwargs(n *node, kwargs *value.Map) error {
	if kwargs == nil {
		return nil
	}
	for _, key := range kwargs.Keys() {
		v, _ := kwargs.Get(key)
		if key != "test" {
			return fmt.Errorf("state functions here do not take %s=; the only key=value argument they read is test=True "+
				"(see `halostat-node --help` for the flags that select an environment or a root)", key)
		}
		on, ok := v.(bool)
		if !ok {
			return fmt.Errorf("test=%v: want True or False", v)
		}
		switch {
		case on:
			n.test = true
		case n.test:
			return fmt.Errorf("test=False cannot turn off test mode that --test or this node's `test: true` turned on; " +
				"remove that to apply for real")
		}
	}
	return nil
}

// runState is `halostat-node state <subcommand>`.
func runState(args *cli.Args) int {
	if len(args.Positional) == 0 {
		cli.Usagef("state needs a subcommand; try `state apply`")
	}
	return runStateFunction(args, args.Positional[0], args.Positional[1:])
}

func runStateFunction(args *cli.Args, fn string, rest []string) int {
	n := setup(args)
	if err := applyStateKwargs(n, args.Kwargs); err != nil {
		cli.Fatalf("%v", err)
	}
	n.useHubIfConfigured(args)
	p := n.compilePillar()
	compiler := n.stateCompiler(p, newJobID())

	compile := func(names []string) *state.Compiled {
		if len(names) == 0 {
			return compiler.CompileHighstate()
		}
		return compiler.CompileSLS(names)
	}

	switch fn {
	case "apply", "highstate", "sls":
		out := compile(rest)
		reportCompilation(n, out)
		if err := out.Err(); err != nil {
			cli.Fatalf("%v", err)
		}
		return applyStates(n, p, out)

	case "show_top":
		out := compile(nil)
		reportCompilation(n, out)
		if err := out.Err(); err != nil {
			cli.Fatalf("%v", err)
		}
		names := make([]any, len(out.SLS))
		for i, s := range out.SLS {
			names[i] = s
		}
		n.out(value.MapOf(n.env, names))
		return 0

	case "show_highstate", "show_sls":
		out := compile(rest)
		reportCompilation(n, out)
		if err := out.Err(); err != nil {
			cli.Fatalf("%v", err)
		}
		// The compiled states carry whatever the tree carries, and a
		// tree carries secrets: a password in `contents:`, a token in a
		// command. `state apply` scrubs what it prints and these forms
		// did not, so the same secret was masked in one and whole in the
		// other. maskValue and not ScrubValue: it replaces a string that
		// IS a registered secret outright, which also covers one shorter
		// than the substring scrubber's floor, and the schema keys here
		// are not data. DIVERGENCE 5.556.
		n.out(maskValue(renderHigh(out), n.secrets))
		return 0

	case "show_lowstate":
		out := compile(rest)
		reportCompilation(n, out)
		if err := out.Err(); err != nil {
			cli.Fatalf("%v", err)
		}
		// See show_highstate above for why this is masked.
		n.out(maskValue(renderLow(out), n.secrets))
		return 0

	case "show_states":
		out := compile(rest)
		reportCompilation(n, out)
		if err := out.Err(); err != nil {
			cli.Fatalf("%v", err)
		}
		ids := make([]any, 0, len(out.Low))
		seen := map[string]bool{}
		for _, ch := range out.Low {
			if seen[ch.ID] {
				continue
			}
			seen[ch.ID] = true
			ids = append(ids, ch.SLS+"."+ch.ID)
		}
		n.out(ids)
		return 0
	}
	cli.Fatalf("state has no subcommand %q; try apply, sls, show_top, show_highstate, show_lowstate, or show_states", fn)
	return 2
}

// stateCompiler builds the compiler for one run. Extracted so that a
// job arriving from a hub is compiled by exactly the same code as
// `halostat-node state apply`, rather than by a second arrangement that
// can drift from it.
func (n *node) stateCompiler(p *value.Map, jobID string) *state.Compiler {
	return &state.Compiler{
		Loader:   n.files,
		Registry: n.registry.States.Signatures(),
		Config: state.Config{
			// SPEC 25.4: nil unless `render_sandbox` is on, in which case
			// every file in this compilation is parsed and rendered in an
			// unprivileged child rather than here.
			Engine: n.renderEngine(),
			// `salt['pillar.get']` and its neighbours are ordinary in an
			// SLS file. The compiler has always passed this through to
			// the renderer and nothing ever set it, so every one of them
			// was undefined.
			Salt: exec.TemplateDispatcher{Registry: n.registry.Exec, Context: n.contextFor(p, jobID)},
			// SPEC 10.1.3 names `yaml_bool_11: false` as the switch a
			// tree throws once it has been audited, and SPEC 10.2.4
			// names `random_seed`. Both were plumbed to the renderer and
			// read from nothing.
			YAMLBool11:       n.cfg.OptionalBool("yaml_bool_11"),
			Nondeterministic: n.cfg.String("random_seed", "deterministic") == "nondeterministic",
			TemplateOptions:  n.templateOptions(),
			Env:              n.env,
			PillarEnv:        n.pillarEnv,
			NodeID:           n.nodeID,
			JobID:            jobID,
			Grains:           n.grainsNow(),
			Pillar:           p,
			ConfigValues:     n.cfg.Effective(config.Node),
			Undefined:        n.undef,
			TopMergeStrategy: n.cfg.String("top_file_merging_strategy", "merge"),
			StateAllowlist:   n.cfg.StringSlice("state_allowlist"),
			StateDenylist:    n.cfg.StringSlice("state_denylist"),
			Test:             n.test,
			GPG:              n.gpgOptions(),
			OnSecret:         n.secrets.Add,
			Secrets:          n.secrets,
			Renderer:         n.defaultRenderer(),
			OnRendered:       n.logRendered,
		},
	}
}

// logRendered logs a file's rendered output at debug level: what Salt
// prints for every SLS and pillar file at debug, without the module
// loading it prints around them. Through the logger, so the redactor
// scrubs a pillar value a template interpolated. DIVERGENCE 5.261.
func (n *node) logRendered(file, sls string, pipeline []string, text string) {
	n.log.Debug("rendered", "file", file, "sls", sls,
		"pipeline", strings.Join(pipeline, "|"), "rendered", text)
}

// applyStates runs the compiled low state and prints the result.
func applyStates(n *node, p *value.Map, compiled *state.Compiled) int {
	// A run from the command line gets the same three spans a run from
	// a hub does. An operator who turns tracing on to find out why a
	// highstate is slow is, more often than not, running it by hand --
	// and a feature that only works under the agent is one they conclude
	// does not work.
	n.startTracing()
	span := n.tracer.StartSpan(tracing.SpanContext{}, "state apply", tracing.KindServer)
	defer span.End()
	span.SetAttr("halostat.node", n.nodeID)
	span.SetAttr("halostat.env", n.env)
	span.SetAttr("halostat.local", true)
	n.jobCtx = tracing.ContextWithSpan(context.Background(), span)
	n.files = n.traceFiles(span)

	ctx := n.context(p)
	r := &runner.Runner{
		States:   n.registry.States,
		Exec:     n.registry.Exec,
		Ctx:      ctx,
		FailHard: n.cfg.Bool("failhard", false),
		Tracer:   n.tracer,
	}
	result := r.Run(compiled.Low)
	// Every value the gpg renderer decrypted, so that a state which puts
	// one in its own name does not put it on the operator's screen.
	result.Secrets = n.secrets

	switch n.format {
	case cli.Nested:
		fmt.Print(result.Nested(false))
	case cli.Quiet:
	default:
		n.out(result.Returns())
	}
	return result.RetCode()
}

// reportCompilation prints the warnings a compilation produced. They go to
// stderr so that piping the output gives only the data.
func reportCompilation(n *node, out *state.Compiled) {
	for _, w := range out.RenderWarnings {
		n.log.Warn(w.String(), "component", "render")
	}
	for _, d := range out.Diags.Warnings().Sorted() {
		n.log.Warn(d.String(), "component", "state")
	}
}

// renderHigh prints the assembled high state.
func renderHigh(out *state.Compiled) *value.Map {
	high := value.NewMap(out.High.Len())
	for _, d := range out.High.Decls() {
		body := value.NewMap(len(d.Funcs) + 2)
		for _, f := range d.Funcs {
			args := make([]any, 0, f.Args.Len())
			for _, e := range f.Args.Entries() {
				// The password the state runs as is never shown, here as in
				// renderLow (5.266). It is a value written in the tree, so
				// the redactor does not hold it and maskValue cannot find
				// it; only the key says what it is. renderLow masked it and
				// this did not, so `show_lowstate` hid what `show_highstate`
				// and `show_sls` printed, to the terminal and, as a job, to
				// the hub's job cache. DIVERGENCE 5.591.
				if value.KeyString(e.Key) == "runas_password" {
					args = append(args, value.MapOf("runas_password", "**********"))
					continue
				}
				args = append(args, value.MapOf(value.KeyString(e.Key), e.Val))
			}
			body.Set(f.Name(), args)
		}
		body.Set("__sls__", d.SLS)
		body.Set("__env__", d.Env)
		high.Set(d.ID, body)
	}
	return high
}

// renderLow prints the ordered low state, which is the fastest way to see
// what a tree will actually do and in what order.
func renderLow(out *state.Compiled) []any {
	low := make([]any, 0, len(out.Low))
	for _, ch := range out.Low {
		m := value.MapOf(
			"__id__", ch.ID,
			"__sls__", ch.SLS,
			"__env__", ch.Env,
			"__run_num__", int64(ch.RunNum),
			"state", ch.State,
			"fun", ch.Fun,
			"name", ch.Name,
		)
		for _, e := range ch.Args.Entries() {
			if value.KeyString(e.Key) == "name" {
				continue
			}
			m.Set(e.Key, e.Val)
		}
		// The runner options as written -- unless, onlyif, creates,
		// retry and the rest -- as Salt's low chunk carries them. A
		// gated state that read as unconditional here was the reason.
		// The password the state runs as is the one never shown.
		// DIVERGENCE 5.266.
		if ch.OptionArgs != nil {
			for _, e := range ch.OptionArgs.Entries() {
				if value.KeyString(e.Key) == "runas_password" {
					m.Set(e.Key, "**********")
					continue
				}
				m.Set(e.Key, e.Val)
			}
		}
		if len(ch.Reqs) > 0 {
			reqs := make([]any, 0, len(ch.Reqs))
			for _, req := range ch.Reqs {
				reqs = append(reqs, value.MapOf(req.Kind.String(), req.Describe()))
			}
			m.Set("__requisites__", reqs)
		}
		low = append(low, m)
	}
	return low
}

// runGrains is `halostat-node grains items|item|get <key>`.
func runGrains(args *cli.Args) int {
	n := setup(args)
	sub := "items"
	if len(args.Positional) > 0 {
		sub = args.Positional[0]
	}
	switch sub {
	case "items":
		n.out(value.MapOf(n.nodeID, n.grainsNow()))
	case "get":
		// `get` is one key and the bare value; `item` is any number of
		// them and a mapping. Taking a second key here and answering
		// about only the first is how a caller reads the wrong grain.
		if len(args.Positional) != 2 {
			cli.Fatalf("grains get takes exactly one key; use `grains item` for several")
		}
		v, ok := value.Traverse(n.grainsNow(), args.Positional[1], ":")
		if !ok {
			v = ""
		}
		n.out(value.MapOf(n.nodeID, v))
	case "item":
		if len(args.Positional) < 2 {
			cli.Usagef("grains item needs a key")
		}
		n.out(value.MapOf(n.nodeID, traverseAll(n.grainsNow(), args.Positional[1:])))
	case "ls", "keys":
		names := make([]any, 0, n.grainsNow().Len())
		for _, k := range n.grainsNow().SortedKeys() {
			names = append(names, k)
		}
		n.out(value.MapOf(n.nodeID, names))
	default:
		cli.Fatalf("grains has no subcommand %q; try items, item, get, or ls", sub)
	}
	return 0
}

// traverseAll resolves several colon-separated keys against one mapping,
// answering with the empty string for a key that is not there, as Salt's
// grains.item and pillar.item do.
func traverseAll(m *value.Map, keys []string) *value.Map {
	out := value.NewMap(len(keys))
	for _, key := range keys {
		v, ok := value.Traverse(m, key, ":")
		if !ok {
			v = ""
		}
		out.Set(key, v)
	}
	return out
}

// runPillar is `halostat-node pillar items|item|get <key>`.
func runPillar(args *cli.Args) int {
	n := setup(args)
	n.useHubIfConfigured(args)
	p := n.compilePillar()
	reveal := args.Bool("reveal", false)
	sub := "items"
	if len(args.Positional) > 0 {
		sub = args.Positional[0]
	}
	switch sub {
	case "items":
		n.out(value.MapOf(n.nodeID, maskPillar(p, reveal, n.secrets)))
	case "get":
		if len(args.Positional) != 2 {
			cli.Fatalf("pillar get takes exactly one key; use `pillar item` for several")
		}
		v, ok := value.Traverse(p, args.Positional[1], ":")
		if !ok {
			v = ""
		}
		n.out(value.MapOf(n.nodeID, maskPillar(v, reveal, n.secrets)))
	case "item":
		if len(args.Positional) < 2 {
			cli.Usagef("pillar item needs a key")
		}
		n.out(value.MapOf(n.nodeID, maskPillar(traverseAll(p, args.Positional[1:]), reveal, n.secrets)))
	default:
		cli.Fatalf("pillar has no subcommand %q; try items, item, or get", sub)
	}
	return 0
}

// maskPillar redacts the secrets in a pillar on its way to the screen.
//
// `pillar items` is the command an operator reaches for while debugging,
// and it once printed every secret the tree carries in clear -- to the
// terminal, and to whatever scrollback, CI log or ticket the output was
// pasted into afterwards (DIVERGENCE 5.88).
//
// What is masked is what the redactor holds: the values the hub decrypted
// compiling this pillar and the strings an external pillar source such
// as the AWS Secrets Manager extension returned, which the hub names in
// its answer, or that this node decrypted compiling the pillar itself. A
// leaf that is one of them, whole, becomes `**********`, however short;
// a longer string with one inside it has that part replaced, so a
// connection string built from a password keeps its host. Every other
// value prints as it is. Keys are never touched, and nor are numbers,
// booleans and nulls.
//
// It used to replace *every* non-empty string, which 5.88 took to be
// Salt's rule. On an estate whose pillar is mostly addresses, host names
// and paths, with a handful of gpg-encrypted credentials, that made the
// command useless for the thing it is run for -- checking what a state
// will see -- and pushed operators to `--reveal`, which prints the
// credentials too. DIVERGENCE 5.256.
//
// A hub too old to name its secrets leaves the node unable to tell, and
// then every value is held (seedPillarSecrets), so every string is masked
// as before. That is the safe side of not knowing.
//
// `--reveal` still prints everything, and having to ask for it is still
// the point. This is a display boundary and nothing else: a template
// still renders against the real pillar.
func maskPillar(v any, reveal bool, secrets *redact.Set) any {
	if reveal {
		return v
	}
	return maskValue(v, secrets)
}

func maskValue(v any, secrets *redact.Set) any {
	switch t := v.(type) {
	case string:
		if secrets.Holds(t) {
			return redact.Placeholder
		}
		return secrets.Scrub(t)
	case *value.Map:
		out := value.NewMap(t.Len())
		for _, e := range t.Entries() {
			out.Set(e.Key, maskValue(e.Val, secrets))
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, item := range t {
			out[i] = maskValue(item, secrets)
		}
		return out
	default:
		// Numbers, booleans and nulls carry no secret on their own and
		// are what a tree branches on, so they are left alone.
		return v
	}
}

// runLint renders and parses without executing, and reports unsupported
// constructs, YAML 1.1 coercions, and duplicate keys. SPEC section 10.1.4.
func runLint(args *cli.Args) int {
	if len(args.Positional) == 0 {
		cli.Usagef("lint needs a path")
	}
	n := setup(args)
	p := n.compilePillar()

	problems := 0
	for _, path := range args.Positional {
		src, err := os.ReadFile(path)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", path, err)
			problems++
			continue
		}
		res, err := render.Render(src, render.Options{
			GPG:       n.gpgOptions(),
			OnSecret:  n.secrets.Add,
			Secrets:   n.secrets,
			File:      path,
			SLS:       strings.TrimSuffix(path, ".sls"),
			Env:       n.env,
			NodeID:    n.nodeID,
			Grains:    n.grainsNow(),
			Pillar:    p,
			Config:    n.cfg.Effective(config.Node),
			Loader:    n.files.Templates(n.env),
			Undefined: n.undef,
		})
		// Linting renders, and rendering a `#!yaml|gpg` file decrypts,
		// so a lint is a place a secret can reach the screen. Its
		// output goes through the redactor like everything else.
		for _, w := range res.Warnings {
			fmt.Println(n.secrets.Scrub(w.String()))
			problems++
		}
		// The rendered output, or the template around the error, after
		// the result line: what Salt shows at debug level in among its
		// module loading, here only for the file asked about. Scrubbed,
		// because rendering a pillar-reading template puts its values in
		// the text. DIVERGENCE 5.261.
		explained := render.Explain(src, path, res, err, args.Bool("rendered", false), n.secrets)
		if err != nil {
			fmt.Println(n.secrets.Scrub(err.Error()))
			if explained != "" {
				fmt.Println(n.secrets.Scrub(explained))
			}
			problems++
			continue
		}
		fmt.Printf("%s: renders and parses; pipeline %s\n", path, strings.Join(res.Pipeline, "|"))
		if explained != "" {
			fmt.Println(n.secrets.Scrub(explained))
		}
	}
	if problems > 0 {
		return 1
	}
	return 0
}

// legacyArgs reports whether this run restores Salt's YAML coercion of
// command line arguments. SPEC section 9.2 names both spellings.
func (n *node) legacyArgs(args *cli.Args) bool {
	return args.Bool("legacy-arg-parse", n.cfg.Bool("legacy_arg_parse", false))
}

// coerceLegacyArgs applies Salt's reading of every command line argument
// as YAML, and says what it did.
//
// This is the transition of SPEC section 9.2 and it is off by default,
// because it is the cause of a package version `1.0` becoming a float
// and `NO` becoming a boolean. Every coercion is logged: the point of
// the switch is to be turned off again, and the log is the list of
// arguments that need a type or a quote first.
func coerceLegacyArgs(logger *hlog.Logger, positional []any, kwargs *value.Map) ([]any, *value.Map) {
	coerced := make([]any, len(positional))
	for i, a := range positional {
		coerced[i] = coerceLegacyArg(logger, fmt.Sprintf("argument %d", i+1), a)
	}
	if kwargs == nil {
		return coerced, nil
	}
	out := value.NewMap(kwargs.Len())
	for _, e := range kwargs.Entries() {
		name := value.KeyString(e.Key)
		out.SetAt(e.Key, coerceLegacyArg(logger, name, e.Val), e.KeyPos, e.ValPos)
	}
	return coerced, out
}

func coerceLegacyArg(logger *hlog.Logger, what string, v any) any {
	s, ok := v.(string)
	if !ok {
		return v
	}
	parsed, _, err := yaml.Parse([]byte(s), yaml.DefaultOptions("<argument>"))
	if err != nil {
		return v
	}
	if _, unchanged := parsed.(string); unchanged {
		return v
	}
	if parsed == nil {
		// An empty argument, or one spelled `null`. Salt reads it as
		// nothing; saying so is more useful than doing it quietly.
		logger.Warn(fmt.Sprintf("%s %q was read as null", what, s), "component", "legacy_arg_parse")
		return parsed
	}
	logger.Warn(fmt.Sprintf("%s %q was read as %s %v", what, s, value.TypeName(parsed), parsed),
		"component", "legacy_arg_parse")
	return parsed
}
