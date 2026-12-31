package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/halostat/halostat/internal/cli"
	"github.com/halostat/halostat/internal/config"
	"github.com/halostat/halostat/internal/fileperm"
	"github.com/halostat/halostat/internal/hub"
	"github.com/halostat/halostat/internal/keystore"
	"github.com/halostat/halostat/internal/pki"
	"github.com/halostat/halostat/internal/policy"
)

var policyUsage = `halostat-hub policy — the RBAC of SPEC section 23.5

  policy show                  the roles and bindings, as loaded
  policy test <principal> <target> <function> [args...]
                               evaluate a request and print the rule that
                               matched, or the reason it was denied

policy flags:
  --runner             evaluate the function as a runner rather than a job
  --target-kind <k>    read the target as this kind (L, C, G, E, ... or
                       list, compound, ...), as the job would be sent;
                       the default is a glob
  --kwarg <k=v>        a keyword argument to include, repeatable as a comma
                       list; the value is read as run reads one, so true
                       and false are booleans and anything else a string
  --env <name>         the environment (saltenv) the job would be sent
                       with; an orchestration runner reads its own
                       env= keyword instead
`

// policyPath is where the file lives.
func policyPath(cfg *config.Config) string {
	return cfg.PathUnderRoot("policy", "policy.yaml")
}

// loadPolicyFile reads the policy for a command line, where a missing
// file is worth saying out loud rather than treating as an empty one.
func loadPolicyFile(cfg *config.Config) (*policy.Policy, string) {
	path := policyPath(cfg)
	src, err := os.ReadFile(path)
	if err != nil {
		cli.Fatalf("there is no policy at %s, so nothing is authorized; "+
			"`halostat-hub keys operator create <name> --admin` writes one", path)
	}
	loaded, warnings, err := policy.Load(src, path)
	if err != nil {
		cli.Fatalf("%v", err)
	}
	for _, w := range warnings {
		fmt.Fprintf(os.Stderr, "warning: %s\n", w.String())
	}
	applyCatalog(loaded)
	// As the served hub's policy has it (loadPolicy), so `policy test`
	// answers a nodegroup target as the hub would.
	groups, err := nodegroupsFrom(cfg)
	if err != nil {
		cli.Fatalf("%v", err)
	}
	loaded.Nodegroups = groups
	return loaded, path
}

func runPolicy(args *cli.Args) int {
	// The same split as `event`: help asked for exits 0, a bare
	// `policy` is a usage error.
	if len(args.Positional) == 0 {
		fmt.Fprint(os.Stderr, policyUsage)
		return cli.ExitUsage
	}
	if args.Positional[0] == "help" {
		fmt.Print(policyUsage)
		return 0
	}
	cfg, err := config.Load(config.Hub, config.LoadOptions{
		Path:         args.Flag("config", ""),
		Root:         args.Flag("root", config.DefaultRoot),
		AllowMissing: true,
	})
	if err != nil {
		cli.Fatalf("%v", err)
	}

	switch args.Positional[0] {
	case "show":
		loaded, path := loadPolicyFile(cfg)
		runnerCatalog := hub.NewRunners().Names()
		fmt.Printf("policy %s\n\n", path)
		for role, rules := range loaded.Roles {
			fmt.Printf("role %s\n", role)
			for i, r := range rules {
				if len(r.ActFor) > 0 {
					fmt.Printf("  %d. act for %s\n", i, strings.Join(r.ActFor, ", "))
				}
				if len(r.Runners) > 0 {
					on := r.Target
					if on == "" {
						on = "no node (no target)"
					}
					fmt.Printf("  %d. runners %s on %s\n", i, strings.Join(r.Runners, ", "), on)
				} else if len(r.Functions) > 0 {
					fmt.Printf("  %d. %s on %s\n", i, strings.Join(r.Functions, ", "), r.Target)
				}
				printArgRules(loaded, r, runnerCatalog)
			}
		}
		fmt.Println()
		for _, b := range loaded.Bindings {
			fmt.Printf("bind %s -> %s\n", b.Principal, strings.Join(b.Roles, ", "))
		}
		names := make([]string, 0, len(loaded.ArbitraryCode))
		for name := range loaded.ArbitraryCode {
			names = append(names, name)
		}
		fmt.Printf("\nnever granted by a wildcard: %s\n", strings.Join(sorted(names), ", "))
		// The list is what the build ships and declares. What it does not
		// ship -- an extension's function above all -- is refused to a
		// pattern too, and cannot be listed: the hub does not know which
		// extensions a node has. DIVERGENCE 5.564.
		fmt.Printf("\nnor any function this build does not ship, such as an extension's\n")
		fmt.Println(pillarReadersLine())
		return 0

	case "test":
		if len(args.Positional) < 4 {
			cli.Usagef("policy test takes a principal, a target, and a function: " +
				"halostat-hub policy test 'cert:CN=alice' 'web*.prod' state.apply")
		}
		kwargs, err := policyTestKwargs(args)
		if err != nil {
			cli.Usagef("%v", err)
		}
		loaded, _ := loadPolicyFile(cfg)
		// The kind is part of the question: `web1.prod,db1.prod` is one
		// string to a glob and two nodes to a list, and a test that
		// could only ask the glob question would say "denied" about a
		// request the hub decides differently. DIVERGENCE 5.296.
		req := policy.Request{
			Principal:  args.Positional[1],
			Target:     args.Positional[2],
			TargetKind: args.Flag("target-kind", ""),
			Fun:        args.Positional[3],
			Arg:        args.Positional[4:],
			Kwarg:      kwargs,
			Test:       args.Bool("test", false),
			Runner:     args.Bool("runner", false),
			// The environment is part of the question for the same
			// reason the kind is: allow_env and deny_env judge it, and
			// a test that could not give one would say "allowed" about
			// a job the hub refuses (issue 620).
			Env: args.Flag("env", ""),
		}
		decision := loaded.Authorize(req)
		fmt.Println(decision.String())
		// A runner granted is not a runner that reaches every node: the
		// targets of the rules granting it are what it reaches, and an
		// operator testing a policy needs to be told which.
		if decision.Allowed && req.Runner {
			scope := loaded.RunnerScope(req.Principal, req.Fun)
			switch {
			case len(scope.Targets) == 0:
				fmt.Println("it reaches no node: no rule granting it names a target")
			default:
				fmt.Printf("it reaches the nodes %s covers\n", strings.Join(scope.Targets, ", "))
			}
		}
		if decision.Allowed {
			return 0
		}
		// Non-zero so a policy can be tested in CI rather than in
		// production, which is what SPEC 23.5 asks this command for.
		return 1
	}
	fmt.Fprintf(os.Stderr, "halostat-hub policy: unknown subcommand %q\n\n%s", args.Positional[0], policyUsage)
	return cli.ExitUsage
}

// policyTestKwargs reads `policy test`'s keyword arguments, and refuses
// any it cannot read rather than leaving it out.
//
// It took the pairs of --kwarg that had an `=` and dropped the rest
// without a word, so a typo was a question about a different request.
// For the rules that look at keywords that is the dangerous direction:
// with `deny_kwargs: [mods]`, `--kwarg mods=evil` was denied and
// `--kwarg mods:evil`, `--kwarg mods` and a bare `--kwarg` were all
// "allowed by role" -- the test a CI job runs to show a keyword is
// refused, passing because the keyword was never asked about. The same
// for a `key=value` written as an argument, the way `run` takes one:
// `policy test` read it as nothing at all. Both are refused now, before
// the policy is read. A pair needs a key and an `=`; a key given twice
// is refused, not settled by whichever came last. DIVERGENCE 5.607.
//
// A value is read as `run` reads one (cli.ParseKwargValue): `true` and
// `false` are booleans, `null` is null, JSON written as JSON is structured,
// and anything else is a string. These stayed strings here, with `--test`
// as the flag for the one keyword that is not (DIVERGENCE 5.493), and a rule
// that requires `test: true` -- compared by type -- then denied what `run`
// sends: the test and the call disagreed, and the refusal read "requires
// test=true ... and the call has test=true" (issue 881, DIVERGENCE 5.607.1).
func policyTestKwargs(args *cli.Args) (map[string]any, error) {
	if args.Kwargs.Len() > 0 {
		return nil, fmt.Errorf("policy test takes keyword arguments as --kwarg key=value, "+
			"not as arguments; %d were given that way", args.Kwargs.Len())
	}
	kwargs := map[string]any{}
	if !args.Has("kwarg") {
		return kwargs, nil
	}
	if args.Flags["kwarg"] == "" {
		return nil, fmt.Errorf("--kwarg needs key=value")
	}
	for _, pair := range strings.Split(args.Flag("kwarg", ""), ",") {
		k, v, ok := strings.Cut(pair, "=")
		_, twice := kwargs[k]
		switch {
		case !ok || k == "":
			return nil, fmt.Errorf("--kwarg %q is not key=value; several are separated by commas, "+
				"so a value cannot hold one", pair)
		case twice:
			return nil, fmt.Errorf("--kwarg gives %s twice", k)
		}
		parsed, err := cli.ParseKwargValue(v)
		if err != nil {
			return nil, fmt.Errorf("--kwarg %s: %w", k, err)
		}
		kwargs[k] = parsed
	}
	return kwargs, nil
}

// printArgRules prints a rule's argument rules, which functions each one
// holds, and what the rule grants that none of them holds.
//
// An argument rule is written under one function's name and holds every
// function that takes the same names (policy.ArgumentFamily, issue 621), so
// the line says which those are: an operator reading `state.apply:
// allow_sls=[web.*]` could not otherwise tell that it holds state.sls too.
// And a rule that has argument rules and grants a function none of them
// holds is the shape issue 621 was -- `state.*` granted, a rule written for
// state.apply -- so it is printed for every rule that has any. A rule with
// no argument rules holds nothing, which its listing already shows.
func printArgRules(loaded *policy.Policy, r policy.Rule, runnerCatalog []string) {
	if len(r.Args) == 0 {
		return
	}
	written := make([]string, 0, len(r.Args))
	for fn := range r.Args {
		written = append(written, fn)
	}
	for _, fn := range sorted(written) {
		a := r.Args[fn]
		fmt.Printf("     %s: allow_sls=%v deny_sls=%v allow_mods=%v deny_kwargs=%v\n",
			fn, a.AllowSLS, a.DenySLS, a.AllowMods, a.DenyKwargs)
		if len(a.AllowEnv) > 0 || len(a.DenyEnv) > 0 {
			fmt.Printf("     %s: allow_env=%v deny_env=%v\n", fn, a.AllowEnv, a.DenyEnv)
		}
		if len(a.RequireKwargs) > 0 {
			fmt.Printf("     %s: require_kwargs=%v\n", fn, a.RequireKwargs)
		}
		// Which family a name is in depends on whether it is asked for as
		// a job or a runner; a rule's args do not say which, so both are
		// printed when both apply.
		for _, runner := range []bool{false, true} {
			if family := policy.ArgumentFamily(fn, runner); len(family) > 0 {
				fmt.Printf("     %s: holds %s\n", fn, strings.Join(family, ", "))
			}
		}
	}
	unheld := loaded.UnheldGrants(r, runnerCatalog)
	if len(unheld) == 0 {
		fmt.Printf("     every function this rule grants is held by an argument rule\n")
		return
	}
	var parts []string
	for _, u := range unheld {
		label := u.Pattern
		if u.Runner {
			label = "runner " + label
		}
		switch {
		case u.Pattern == u.Names[0] && u.Granted == 1:
			parts = append(parts, label)
		case len(u.Names) == u.Granted:
			parts = append(parts, fmt.Sprintf("%s (all %d it grants)", label, u.Granted))
		default:
			parts = append(parts, fmt.Sprintf("%s (%d of the %d it grants: %s)",
				label, len(u.Names), u.Granted, strings.Join(u.Names, ", ")))
		}
	}
	fmt.Printf("     no argument rule holds: %s\n", strings.Join(parts, "; "))
}

// pillarReadersLine is `policy show`'s account of the other set no
// wildcard grants: the functions that hand a node's pillar to the caller.
// It is a line of its own, not names added to the arbitrary-code list,
// because the two are different reasons and the operator choosing whether
// to name one wants to know which it is. DIVERGENCE 5.563.
func pillarReadersLine() string {
	functions, runners := policy.PillarReaders()
	return fmt.Sprintf("reads a node's pillar, which a wildcard never grants: functions %s; runners %s",
		strings.Join(functions, ", "), strings.Join(runners, ", "))
}

func sorted(in []string) []string {
	out := append([]string(nil), in...)
	for i := range out {
		for j := i + 1; j < len(out); j++ {
			if out[j] < out[i] {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out
}

// bootstrapAdmin writes the administrator binding SPEC 23.5 names, so
// that a hub with a policy of nothing can be given a first operator
// without hand-editing YAML.
//
// It refuses to touch an existing policy: merging into a file an
// operator has written is how a grant appears that nobody asked for.
func bootstrapAdmin(cfg *config.Config, name string) (string, error) {
	path := policyPath(cfg)
	if _, err := os.Stat(path); err == nil {
		return "", fmt.Errorf("%s already exists; add the binding by hand:\n\n%s",
			path, adminStanza(name))
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return "", err
	}
	if err := fileperm.WriteFile(path, []byte(adminPolicy(name)), 0o600); err != nil {
		return "", err
	}
	// The handbook has an operator run this as root, and the hub runs
	// as its own account. A root-owned 0600 policy is one that account
	// cannot read, and loadPolicy is fatal on that: the hub the operator
	// was bootstrapping would not start. Measured on beastie (FreeBSD
	// 15.1). So the file takes its directory's owner, as the key store's
	// records do (DIVERGENCE 5.285): the configuration directory is the
	// hub account's on a hub that runs as one.
	if err := adoptOwner(path, filepath.Dir(path)); err != nil {
		return "", fmt.Errorf("%s was written but could not be given to its directory's owner: %w", path, err)
	}
	return path, nil
}

// adoptOwner is keystore.InheritOwner, a variable so that a test that is
// not root can see it asked for.
var adoptOwner = keystore.InheritOwner

func adminStanza(name string) string {
	return fmt.Sprintf(`  - principal: '%s'
    roles: ['administrator']
`, pki.Principal(name))
}

// adminPolicy is the bootstrap file. The administrator role names the
// arbitrary-code functions explicitly, because a wildcard does not
// grant them and pretending otherwise here would teach the wrong shape.
func adminPolicy(name string) string {
	var arbitrary []string
	for fn := range arbitraryCodeFunctions() {
		arbitrary = append(arbitrary, "        - '"+fn+"'")
	}
	arbitrary = sorted(arbitrary)
	return fmt.Sprintf(`# halostat RBAC. SPEC section 23.5: deny by default, one rule names both a
# target and the functions permitted against it, and a request must
# match one rule entirely.
#
# Written by `+"`halostat-hub keys operator create %s --admin`"+`. It grants one
# operator everything, which is a bootstrap and not a destination:
# narrow it, and add roles for the people who do not need all of it.
roles:
  administrator:
    - target: '*'
      functions:
        - '*'
        # A wildcard never grants a function that runs arbitrary code,
        # so each one is named. Removing a line here removes the
        # permission; that is the point of them being separate.
%s
    # A runner reaches the nodes its rule's target covers, and a rule
    # with no target reaches none of them (issue 321, M-56).
    - target: '*'
      runners: ['*']

bindings:
%s`, name, strings.Join(arbitrary, "\n"), adminStanza(name))
}
