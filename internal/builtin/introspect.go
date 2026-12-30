package builtin

import (
	"errors"
	"fmt"
	"path"
	"strings"

	"github.com/halostat/halostat/internal/exec"
	"github.com/halostat/halostat/internal/signature"
	"github.com/halostat/halostat/internal/states"
	"github.com/halostat/halostat/internal/value"
)

// registerIntrospect installs the modules that read the node's own
// compiled data: grains, pillar, config, and the module state that lets an
// SLS file call an execution module.
//
// `grains.filter_by` earns its place here on its own: SLS trees use it
// heavily to pick a per-platform map, and a tree that cannot call it does
// not compile at all.
func registerIntrospect(r *Registries) {
	registerGrainsModule(r)
	registerPillarModule(r)
	registerConfigModule(r)
	registerModuleState(r)
	registerSaltutil(r)
}

func registerGrainsModule(r *Registries) {
	r.Exec.Add(
		exec.Module{
			Sig: signature.Signature{
				Module: "grains", Function: "items",
				Doc:      "Return every grain.",
				TestMode: signature.TestNotApplicable,
				Section:  "14",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) { return c.Grains, nil },
		},
		exec.Module{
			Sig: signature.Signature{
				Module: "grains", Function: "get",
				Doc: "Return one grain by colon-delimited path, with a default.",
				Params: []signature.Param{
					req("key", signature.String, "The grain path, such as `os_family` or `ip_interfaces:lo0`."),
					opt("default", signature.Any, nil, "What to return when the path does not resolve."),
					opt("delimiter", signature.String, ":", "The path delimiter."),
				},
				TestMode: signature.TestNotApplicable,
				Section:  "14",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) {
				return traverseArg(c.Grains, args), nil
			},
		},
		exec.Module{
			Sig: signature.Signature{
				Module: "grains", Function: "item",
				Doc: "Return one or more grains as a mapping.",
				// Variadic, as Salt's `grains.item(*args)` is: the
				// command line is `grains.item os os_family`, one name
				// per argument. A single List parameter made the second
				// name an error on every node, and the command
				// docs/operations.md gives for checking an estate's FIPS
				// state was one of the casualties (issue 306).
				Params: []signature.Param{{
					Name: "names", Type: signature.List, Required: true, Variadic: true,
					Doc: "The grain names, one per argument, or one list of them.",
				}},
				TestMode: signature.TestNotApplicable,
				Section:  "14",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) {
				out := value.NewMap(4)
				for _, name := range grainNames(args) {
					v, _ := c.Grains.Get(name)
					out.Set(name, v)
				}
				return out, nil
			},
		},
		exec.Module{
			Sig: signature.Signature{
				Module: "grains", Function: "has_value",
				Doc:      "Report whether a grain path resolves.",
				Params:   []signature.Param{req("key", signature.String, "The grain path.")},
				TestMode: signature.TestNotApplicable,
				Section:  "14",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) {
				_, ok := value.Traverse(c.Grains, states.Str(args, "key", ""), ":")
				return ok, nil
			},
		},
		exec.Module{
			Sig: signature.Signature{
				Module: "grains", Function: "equals",
				Doc: "Report whether a grain equals a value.",
				Params: []signature.Param{
					req("key", signature.String, "The grain path."),
					req("value", signature.Any, "The value to compare against."),
				},
				TestMode: signature.TestNotApplicable,
				Section:  "14",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) {
				got, ok := value.Traverse(c.Grains, states.Str(args, "key", ""), ":")
				if !ok {
					return false, nil
				}
				want, _ := args.Get("value")
				return value.KeyString(got) == value.KeyString(want), nil
			},
		},
		exec.Module{
			Sig: signature.Signature{
				Module: "grains", Function: "filter_by",
				Doc: "Pick a value from a per-platform map, keyed on a grain.",
				Params: []signature.Param{
					req("lookup", signature.Map, "The map from grain value to result."),
					opt("grain", signature.String, "os_family", "Which grain to key on."),
					opt("merge", signature.Map, nil, "A mapping deep-merged over the chosen entry."),
					opt("default", signature.String, "default", "The key to fall back to."),
					opt("base", signature.String, "", "A key merged underneath every result."),
				},
				TestMode: signature.TestNotApplicable,
				Section:  "14",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) {
				return grainsFilterBy(c, args)
			},
		},
	)
}

// grainsFilterBy is Salt's per-platform map lookup, including the merge,
// default, and base arguments that SLS trees rely on.
//
// The lookup key is matched exactly first and then as a glob, which is how
// a map keyed on `Ubuntu-22*` finds a node whose osfinger is `Ubuntu-22`.
func grainsFilterBy(c *exec.Context, args *value.Map) (any, error) {
	lookup := states.Mapping(args, "lookup")
	if lookup == nil {
		return nil, fmt.Errorf("filter_by needs a lookup mapping")
	}
	grainName := states.Str(args, "grain", "os_family")
	grainValue := ""
	if v, ok := value.Traverse(c.Grains, grainName, ":"); ok {
		grainValue = value.KeyString(v)
	}

	var chosen any
	var found bool
	if v, ok := lookup.Get(grainValue); ok {
		chosen, found = v, true
	}
	if !found {
		for _, e := range lookup.Entries() {
			if globMatchKey(value.KeyString(e.Key), grainValue) {
				chosen, found = e.Val, true
				break
			}
		}
	}
	if !found {
		if v, ok := lookup.Get(states.Str(args, "default", "default")); ok {
			chosen, found = v, true
		}
	}
	if !found {
		return nil, nil
	}

	result := value.Deep(chosen)
	if base := states.Str(args, "base", ""); base != "" {
		if b, ok := lookup.Get(base); ok {
			result = value.Merge(value.Deep(b), result, value.MergeOpts{Strategy: value.Recurse})
		}
	}
	if merge := states.Mapping(args, "merge"); merge != nil {
		result = value.Merge(result, merge, value.MergeOpts{Strategy: value.Recurse})
	}
	return result, nil
}

// globMatchKey matches a lookup key against a grain value with path.Match
// semantics, which is what makes `Ubuntu-22*` a usable key.
func globMatchKey(pattern, s string) bool {
	if !strings.ContainsAny(pattern, "*?[") {
		return false
	}
	ok, err := path.Match(pattern, s)
	return err == nil && ok
}

func registerPillarModule(r *Registries) {
	r.Exec.Add(
		exec.Module{
			Sig: signature.Signature{
				Module: "pillar", Function: "items",
				Doc:      "Return this node's compiled pillar.",
				TestMode: signature.TestNotApplicable,
				Section:  "12",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) { return c.PillarOrErr() },
		},
		exec.Module{
			Sig: signature.Signature{
				Module: "pillar", Function: "raw",
				Doc:      "Return this node's compiled pillar without recompiling it.",
				TestMode: signature.TestNotApplicable,
				Section:  "12",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) { return c.PillarOrErr() },
		},
		exec.Module{
			Sig: signature.Signature{
				Module: "pillar", Function: "get",
				Doc: "Return one pillar value by colon-delimited path, with a default.",
				Params: []signature.Param{
					req("key", signature.String, "The pillar path, such as `nginx:workers`."),
					opt("default", signature.Any, nil, "What to return when the path does not resolve."),
					opt("delimiter", signature.String, ":", "The path delimiter."),
					opt("merge", signature.Bool, false, "Deep merge the default under the value."),
				},
				TestMode: signature.TestNotApplicable,
				Section:  "12",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) {
				pillar, err := c.PillarOrErr()
				if err != nil {
					return nil, err
				}
				got := traverseArg(pillar, args)
				if !states.Bool(args, "merge", false) {
					return got, nil
				}
				def, _ := args.Get("default")
				defMap, defOK := def.(*value.Map)
				gotMap, gotOK := got.(*value.Map)
				if defOK && gotOK {
					return value.Merge(defMap, gotMap, value.MergeOpts{Strategy: value.Recurse}), nil
				}
				return got, nil
			},
		},
		exec.Module{
			Sig: signature.Signature{
				Module: "pillar", Function: "keys",
				Doc:      "Return the top-level pillar keys.",
				TestMode: signature.TestNotApplicable,
				Section:  "12",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) {
				pillar, err := c.PillarOrErr()
				if err != nil {
					return nil, err
				}
				return toAnyList(pillar.SortedKeys()), nil
			},
		},
	)
}

// traverseArg resolves the `key`, `default`, and `delimiter` arguments the
// grains and pillar getters share.
func traverseArg(root *value.Map, args *value.Map) any {
	key := states.Str(args, "key", "")
	delim := states.Str(args, "delimiter", ":")
	if delim == "" {
		delim = ":"
	}
	if v, ok := value.Traverse(root, key, delim); ok {
		return v
	}
	def, _ := args.Get("default")
	return def
}

func registerConfigModule(r *Registries) {
	r.Exec.Add(
		exec.Module{
			Sig: signature.Signature{
				Module: "config", Function: "get",
				Doc: "Return a setting, searching pillar, then grains, then the configuration with its defaults.",
				Params: []signature.Param{
					req("key", signature.String, "The colon-delimited path."),
					opt("default", signature.Any, nil, "What to return when nothing has it."),
				},
				TestMode: signature.TestNotApplicable,
				Section:  "15.2",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) {
				key := states.Str(args, "key", "")
				pillar, err := c.PillarOrErr()
				if err != nil {
					return nil, err
				}
				// Pillar first, then grains, then configuration: the same
				// order Salt searches, so a tree that overrides a
				// configuration value in pillar keeps working.
				for _, src := range []*value.Map{pillar, c.Grains, c.Config} {
					if v, ok := value.Traverse(src, key, ":"); ok {
						return v, nil
					}
				}
				def, _ := args.Get("default")
				return def, nil
			},
		},
		exec.Module{
			Sig: signature.Signature{
				Module: "config", Function: "option",
				Doc: "Return a configuration setting, or its default when nothing sets it.",
				Params: []signature.Param{
					req("key", signature.String, "The colon-delimited path."),
					opt("default", signature.Any, nil, "What to return when it is not set."),
				},
				TestMode: signature.TestNotApplicable,
				Section:  "15.2",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) {
				return traverseArg(c.Config, args), nil
			},
		},
		exec.Module{
			Sig: signature.Signature{
				Module: "config", Function: "values",
				Doc:      "Return the effective configuration, defaults included, with secrets redacted.",
				TestMode: signature.TestNotApplicable,
				Section:  "15.2",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) { return c.Config, nil },
		},
	)
}

// registerModuleState installs `module.run`, which is how an SLS file
// calls an execution module.
//
// It is marked arbitrary_code, because the function it calls is chosen by
// the caller: granting `module.run` is granting every module. SPEC section
// 23.5 refuses to grant it by wildcard for exactly that reason.
//
// Salt's own `module.run` forwards kwargs the state itself does not
// recognise straight through to the function being called — writing
// `- cwd: /tmp` beside `- name: cmd.run` needs no `kwargs:` nesting — and
// validating against `name`/`args`/`kwargs` alone, as every other state
// does, would refuse that tree rather than run it. `AnyKwargs` is what
// lets an unrecognised key reach `run` at all instead of failing at bind
// time; without it, the loop below would never see the key it exists to
// collect.
func registerModuleState(r *Registries) {
	run := func(c *exec.Context, args *value.Map) (states.Result, error) {
		fn := states.Str(args, "name", "")
		if fn == "" {
			return states.False("This state needs a module.function to call."), nil
		}
		// Keys written directly on the state (anything AnyKwargs admitted
		// besides name/args/kwargs) are collected first, and an explicit
		// `kwargs:` entry wins a collision — it names itself as kwargs,
		// where a bare key's role is inferred.
		callArgs := value.NewMap(4)
		for _, e := range args.Entries() {
			switch value.KeyString(e.Key) {
			case "name", "args", "kwargs":
			default:
				callArgs.SetAt(e.Key, e.Val, e.KeyPos, e.ValPos)
			}
		}
		if kw := states.Mapping(args, "kwargs"); kw != nil {
			for _, e := range kw.Entries() {
				callArgs.SetAt(e.Key, e.Val, e.KeyPos, e.ValPos)
			}
		}
		var positional []any
		if v, ok := args.Get("args"); ok {
			if list, ok := v.([]any); ok {
				positional = list
			}
		}

		if c.Test {
			return states.WouldChange(
				fmt.Sprintf("The module function %s would be called.", fn),
				value.MapOf(fn, states.Change("not called", "called")),
			), nil
		}
		if c.Dispatch == nil {
			return states.False("No module dispatcher is available to this run."), nil
		}
		// CallPositional, not Call: Call binds with no positional
		// arguments at all, so an `args:` list was accepted here and
		// silently dropped before it ever reached the function it named.
		out, err := c.Dispatch.CallPositional(c, fn, positional, callArgs)
		if err != nil {
			return states.False(fmt.Sprintf("%s could not be called: %v", fn, err)), nil
		}
		return states.Changed(
			fmt.Sprintf("The module function %s was called.", fn),
			value.MapOf("ret", out),
		), nil
	}

	r.States.Add(
		syncExtensionsState("sync_all", nil,
			"Fetch every signed extension bundle this node is entitled to."),
		syncExtensionsState("sync_modules", []string{"module"},
			"Fetch the module extensions this node is entitled to."),
		syncExtensionsState("sync_states", []string{"state"},
			"Fetch the state extensions this node is entitled to."),
		syncExtensionsState("sync_grains", []string{"grain"},
			"Fetch the grain extensions this node is entitled to."),
		syncExtensionsState("sync_beacons", []string{"beacon"},
			"Fetch the beacon extensions this node is entitled to."),
		syncExtensionsState("sync_returners", []string{"returner"},
			"Fetch the returner extensions this node is entitled to."),
		syncExtensionsState("sync_renderers", []string{"renderer"},
			"Fetch the renderer extensions this node is entitled to."),
		states.Module{
			Sig: signature.Signature{
				Module: "module", Function: "run",
				Doc: "Call an execution module function from a state. A keyword " +
					"argument the function takes may be written directly on the " +
					"state instead of nested under `kwargs`.",
				Params: []signature.Param{
					nameParam("The module.function to call. Defaults to the state ID."),
					opt("args", signature.List, nil, "Positional arguments."),
					opt("kwargs", signature.Map, nil, "Keyword arguments."),
				},
				Mutates:       true,
				ArbitraryCode: true,
				TestMode:      signature.TestUnreliable,
				Section:       "15.5",
				// The function being called has its own parameter list,
				// which this state does not and must not know — refusing
				// a key here would be validating against the wrong
				// signature. See the package comment above.
				AnyKwargs: true,
			},
			Fn:       run,
			ModWatch: run,
		},
		states.Module{
			Sig: signature.Signature{
				Module: "module", Function: "wait",
				Doc: "Call an execution module function only when a watch requisite fires. " +
					"A keyword argument the function takes may be written directly on the " +
					"state instead of nested under `kwargs`.",
				Params: []signature.Param{
					nameParam("The module.function to call. Defaults to the state ID."),
					opt("args", signature.List, nil, "Positional arguments."),
					opt("kwargs", signature.Map, nil, "Keyword arguments."),
				},
				Mutates:       true,
				ArbitraryCode: true,
				// Bound at compile time against this signature even though
				// `wait`'s own Fn never calls the target — ModWatch does,
				// on the same signature `run` uses — so refusing here
				// would fail a tree `run`'s sibling accepts.
				AnyKwargs: true,
				TestMode:  signature.TestUnreliable,
				Section:   "15.5",
			},
			Fn: func(c *exec.Context, args *value.Map) (states.Result, error) {
				return states.True("This call waits for a watch requisite to fire, and none did."), nil
			},
			ModWatch: run,
		},
	)
}

// registerSaltutil installs the maintenance functions Salt puts under
// saltutil. The name is retained by SPEC section 2.3, because it is
// accurate and carries no baggage.
func registerSaltutil(r *Registries) {

	r.Exec.Add(
		exec.Module{
			Sig: signature.Signature{
				Module: "saltutil", Function: "refresh_grains",
				Doc:      "Re-collect this node's grains.",
				Mutates:  false,
				TestMode: signature.TestNotApplicable,
				Section:  "14",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) {
				// A local run collects grains at start, so a refresh
				// inside one run has nothing to do; the daemon overrides
				// this when it arrives.
				return true, nil
			},
		},
		exec.Module{
			Sig: signature.Signature{
				Module: "saltutil", Function: "refresh_pillar",
				Doc:      refreshPillarDoc,
				TestMode: signature.TestNotApplicable,
				Section:  "12.8",
			},
			Fn: refreshPillar,
		},
		syncExtensions("sync_all", nil,
			"Fetch the signed, pinned extension bundles this node is entitled to."),
		syncExtensions("sync_modules", []string{"module"},
			"Fetch the module extensions this node is entitled to."),
		syncExtensions("sync_states", []string{"state"},
			"Fetch the state extensions this node is entitled to."),
		syncExtensions("sync_grains", []string{"grain"},
			"Fetch the grain extensions this node is entitled to."),
		syncExtensions("sync_beacons", []string{"beacon"},
			"Fetch the beacon extensions this node is entitled to."),
		syncExtensions("sync_returners", []string{"returner"},
			"Fetch the returner extensions this node is entitled to."),
		syncExtensions("sync_renderers", []string{"renderer"},
			"Fetch the renderer extensions this node is entitled to."),
		exec.Module{
			Sig: signature.Signature{
				Module: "event", Function: "send",
				Doc: "Fire an event onto the hub's bus. The hub namespaces the tag " +
					"under this node, so a node cannot forge one that looks like the " +
					"hub's own.",
				TestMode: signature.TestNotApplicable,
				Section:  "17.3",
				Params: []signature.Param{
					req("tag", signature.String, "The tag, under this node's namespace."),
					opt("data", signature.Map, nil, "The payload."),
				},
			},
			Fn: sendEvent,
		},
	)

	// pillar.refresh is the new name; the old one is aliased, as SPEC
	// section 12.8 requires.
	r.Exec.Add(exec.Module{
		Sig: signature.Signature{
			Module: "pillar", Function: "refresh",
			Doc:      refreshPillarDoc,
			TestMode: signature.TestNotApplicable,
			Section:  "12.8",
		},
		Fn: refreshPillar,
	})
}

// refreshPillarDoc is one sentence for two names, so the pair cannot
// drift into describing different behaviour.
const refreshPillarDoc = "Recompile this node's pillar, from the hub or from the local " +
	"roots, and report how many top-level keys it produced. The run in progress keeps " +
	"the pillar it started with; the next one uses the rebuilt version."

// refreshPillar backs `pillar.refresh` and `saltutil.refresh_pillar`.
//
// It rebuilds rather than invalidating a cache, because there is no
// cache: a node asks the hub on every run, precisely so that an
// operator who changes a value sees the next highstate use it. What the
// function is therefore *for* is finding out now whether the pillar
// still compiles, rather than at the start of the next state run.
func refreshPillar(c *exec.Context, args *value.Map) (any, error) {
	if c.RecompilePillar == nil {
		return nil, fmt.Errorf("this context has no pillar to rebuild")
	}
	p, err := c.RecompilePillar()
	if err != nil {
		return nil, err
	}
	out := value.NewMap(2)
	out.Set("refreshed", true)
	out.Set("keys", int64(p.Len()))
	return out, nil
}

// sendEvent backs `event.send`.
func sendEvent(c *exec.Context, args *value.Map) (any, error) {
	if c.Events == nil {
		return nil, fmt.Errorf(
			"this node has no hub to send an event to; `event.send` needs an enrolled node")
	}
	tag, _ := args.Get("tag")
	name := value.KeyString(tag)
	if name == "" {
		return nil, fmt.Errorf("an event needs a tag")
	}

	data := map[string]any{}
	if raw, ok := args.Get("data"); ok && raw != nil {
		m, ok := raw.(*value.Map)
		if !ok {
			return nil, fmt.Errorf("the data argument is a mapping, not %s", value.TypeName(raw))
		}
		for _, e := range m.Entries() {
			data[value.KeyString(e.Key)] = e.Val
		}
	}
	if err := c.Events.Send(name, data); err != nil {
		return nil, err
	}
	return true, nil
}

// syncExtensionsState is the state form of one `saltutil.sync_*`.
//
// An estate's tree writes these -- `shared/salt/extmods.sls` hangs one on
// an `onchanges` against the file it just wrote -- and this build had the
// execution functions without the states, so such a tree did not compile.
// It was recorded here as a refusal on the reasoning that `sync_all`
// ships Python to a node and this model has no such step. That reasoning
// described Salt's meaning rather than this build's: SPEC 24.5 already
// maps these names onto fetching signed, pinned bundles, and the
// execution half has done exactly that since it was written. The state
// was a gap, not a decision.
//
// The `onchanges` is the reason the state has to be real rather than
// accepted and ignored. A no-op reports no change, so a requisite hung
// on it never fires, and a tree whose extensions are fetched only when
// their definition changes would quietly stop fetching them.
func syncExtensionsState(function string, kinds []string, doc string) states.Module {
	return states.Module{
		Sig: signature.Signature{
			Module: "saltutil", Function: function,
			Doc: doc + " It fetches and does not load: what is running does not change until the node restarts.",
			Params: []signature.Param{
				nameParam("Unused; Salt's sync states take a name and ignore it."),
				opt("refresh", signature.Bool, true,
					"Accepted for Salt's spelling. This build has no separate module cache to invalidate, "+
						"so a fetch is the whole of it."),
			},
			Mutates: true,
			// Fetching is the change, so there is no way to find out what
			// would happen without doing it.
			TestMode: signature.TestUnreliable,
			Section:  "24.5",
		},
		Fn: func(c *exec.Context, args *value.Map) (states.Result, error) {
			return syncExtensionsResult(c, function, kinds)
		},
		ModWatch: func(c *exec.Context, args *value.Map) (states.Result, error) {
			return syncExtensionsResult(c, function, kinds)
		},
	}
}

func syncExtensionsResult(c *exec.Context, function string, kinds []string) (states.Result, error) {
	if c.SyncExtensions == nil {
		return states.False("This node has no file server to synchronize extensions from."), nil
	}
	if c.Test {
		return states.WouldChange(fmt.Sprintf(
			"saltutil.%s would fetch this node's extension bundles. Whether any of them differ "+
				"cannot be known without fetching them, so this reports a change either way.", function),
			value.MapOf("extensions", "would be fetched")), nil
	}

	out, err := c.SyncExtensions(kinds)
	if err != nil {
		return states.False(fmt.Sprintf("The extensions could not be synchronized: %v", err)), nil
	}
	report, ok := out.(*value.Map)
	if !ok {
		return states.False(fmt.Sprintf("The synchronization returned %T rather than a report.", out)), nil
	}

	changed, _ := report.Get("changed")
	entries, _ := report.Get("extensions")
	list, _ := entries.([]any)

	if b, _ := changed.(bool); !b {
		return states.True(fmt.Sprintf(
			"Every extension bundle this node is entitled to is already fetched (%d).", len(list))), nil
	}
	// The report names each bundle and what happened to it, including the
	// refused ones, which is the half an operator most needs.
	return states.Changed(fmt.Sprintf("%d extension bundle(s) were fetched. They load when the node restarts.",
		len(list)), value.MapOf("extensions", list)), nil
}

// syncExtensions builds one `saltutil.sync_*` function.
//
// SPEC 24.5 keeps the Salt names and states the behavioural difference
// plainly: synchronization no longer means "the agent will now execute
// new code from the file server", it means "the agent has fetched
// signed, pinned bundles". What runs does not change until the node
// next loads them, and the answer says so.
// kindList renders the extension kinds a sync would fetch, for the dry
// run's answer.
func kindList(kinds []string) []any {
	if len(kinds) == 0 {
		return []any{"every kind"}
	}
	out := make([]any, len(kinds))
	for i, k := range kinds {
		out[i] = k
	}
	return out
}

func syncExtensions(function string, kinds []string, doc string) exec.Module {
	return exec.Module{
		Sig: signature.Signature{
			Module: "saltutil", Function: function,
			Doc:     doc + " It fetches and does not load: what is running does not change until the node restarts.",
			Mutates: true,
			// Unreliable rather than not-applicable, which is what this
			// said, and which was a contradiction on its face: a
			// function that changes the system cannot be a function
			// test mode does not apply to. `internal/builtin`'s guard
			// has forbidden that pairing for state modules since it was
			// written and nothing said it for execution modules, so
			// these seven declared it and fetched bundles under a dry
			// run.
			//
			// Unreliable is the honest level, and it is the one the
			// state form of the same operation already declared: what a
			// sync would change is decided by what the file server has,
			// which cannot be known without asking it.
			TestMode: signature.TestUnreliable,
			Section:  "24.5",
		},
		Fn: func(c *exec.Context, args *value.Map) (any, error) {
			if c.SyncExtensions == nil {
				return nil, errors.New("this node has no file server to synchronize extensions from")
			}
			if c.Test {
				return value.MapOf("would_sync", kindList(kinds)), nil
			}
			return c.SyncExtensions(kinds)
		},
	}
}

// grainNames reads `grains.item`'s names, which arrive in one of three
// shapes: each name its own argument, which the variadic binding
// collects into a list of strings; a single list, from a state's YAML or
// a keyword `names=[…]`; or, from --legacy-arg-parse, a list as one of
// the arguments, which the binding wraps in a second list. The last was
// the only multi-name form that worked before `names` was variadic, so
// it is flattened rather than read as one grain called "[os, os_family]".
func grainNames(args *value.Map) []string {
	v, _ := args.Get("names")
	var out []string
	var walk func(any)
	walk = func(v any) {
		switch t := v.(type) {
		case nil:
		case []any:
			for _, item := range t {
				walk(item)
			}
		case []string:
			out = append(out, t...)
		default:
			out = append(out, value.KeyString(t))
		}
	}
	walk(v)
	return out
}
