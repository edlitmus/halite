package main

import (
	"context"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/halostat/halostat/internal/cli"
	"github.com/halostat/halostat/internal/hub"
	"github.com/halostat/halostat/internal/transport"
	"github.com/halostat/halostat/internal/value"
)

// runRunner is `halostat-hub runner <module.function> [args]`, the old
// `salt-run`.
//
// A runner runs on the hub, so this command is a request to the hub
// rather than work done here — including when it is typed on the hub
// itself. `run` makes the same argument: an operator authenticates with
// a certificate, and "logged in on the hub" is not a credential.
func runRunner(args *cli.Args) int {
	if len(args.Positional) == 0 {
		fmt.Fprint(os.Stderr, runnerUsage)
		return cli.ExitUsage
	}

	switch args.Positional[0] {
	case "list":
		return runnerList(args)
	case "doc":
		return runnerDoc(args)
	}

	fun := args.Positional[0]
	if !strings.Contains(fun, ".") {
		cli.Fatalf("%q is not a runner; a runner is named module.function, as in manage.up", fun)
	}

	kwargs := map[string]any{}
	for _, e := range args.Kwargs.Entries() {
		if k, ok := e.Key.(string); ok {
			kwargs[k] = e.Val
		}
	}
	// Read before the call, not after it. A runner is not a question
	// that can be asked twice for free: `keys.accept` decides a key,
	// `state.orchestrate` runs one, `event.send` puts an event on the bus.
	// `--out tabel` ran the runner and then exited with a usage error,
	// and the operator who retyped it ran it again. `run` has checked
	// its --out first since 5.225. DIVERGENCE 5.608.
	format, err := cli.ParseFormat(args.Flag("out", "nested"))
	if err != nil {
		cli.Usagef("%v", err)
	}

	// An orchestration through this command is `orch run`'s call, and it
	// waited on the one request, which has thirty seconds: a longer run
	// failed here while it went on on the hub (issue 822, after 815 fixed
	// `orch run`). So it is waited for the way `orch run` waits.
	//
	// Only the runners that take `async`, not every runner. The rest have
	// no way to answer before their work is done -- the hub binds keyword
	// arguments strictly and refuses an `async` they do not declare -- so
	// waiting for any runner would need a second mechanism on the hub for
	// work that is, today, short. The one exception found is event.listen,
	// whose own timeout can be set past the client's; that is a timeout
	// the operator chose, and it is not this.
	wait := transport.WaitsForRunner(fun, kwargs)

	client := operatorClient(args)
	res, err := client.Runner(context.Background(), transport.RunnerRequest{
		Fun:   fun,
		Arg:   args.Positional[1:],
		Kwarg: kwargs,
	})
	if err != nil {
		cli.Fatalf("%v", err)
	}

	if !res.Success {
		fmt.Fprintf(os.Stderr, "%s: %s\n", res.Fun, res.Error)
		return 1
	}

	raw := res.Return
	if jid := transport.StartedRun(res); wait && jid != "" {
		ret, unseen := waitForStartedRun(client, res.JID, jid)
		if ret == nil {
			return unseen
		}
		if !ret.Success {
			// As before, a failure prints its sentence and not the return;
			// the job keeps no sentence, so this one names the run.
			message := ret.FailureText()
			if message == "" {
				message = failedRunMessage(jid)
			}
			fmt.Fprintf(os.Stderr, "%s: %s\n", res.Fun, message)
			return 1
		}
		raw = ret.Return
	}

	decoded, err := value.DecodeJSON(raw)
	if err != nil {
		cli.Fatalf("the hub's answer is not readable: %v", err)
	}
	if err := cli.Write(os.Stdout, decoded, format, 2); err != nil {
		cli.Fatalf("%v", err)
	}
	return 0
}

// runnerList prints the inventory, built and pending alike.
//
// It answers from this binary rather than from the hub. The inventory
// is a property of the build, and an operator asking what runners exist
// is often doing so because they cannot reach the hub.
func runnerList(args *cli.Args) int {
	reg := hub.NewRunners()
	sigs := reg.Signatures()

	format, err := cli.ParseFormat(args.Flag("out", "nested"))
	if err != nil {
		cli.Fatalf("%v", err)
	}
	if format == cli.JSON || format == cli.YAML {
		out := value.NewMap(0)
		for _, name := range reg.Names() {
			entry := value.NewMap(2)
			sig, _ := sigs.Lookup(name)
			entry.Set("doc", sig.Doc)
			if when, pending := reg.Pending(name); pending {
				entry.Set("pending", when)
			}
			out.Set(name, entry)
		}
		if err := cli.Write(os.Stdout, out, format, 2); err != nil {
			cli.Fatalf("%v", err)
		}
		return 0
	}

	byModule := map[string][]string{}
	for _, name := range reg.Names() {
		module, _, _ := strings.Cut(name, ".")
		byModule[module] = append(byModule[module], name)
	}
	modules := make([]string, 0, len(byModule))
	for m := range byModule {
		modules = append(modules, m)
	}
	sort.Strings(modules)

	for _, module := range modules {
		fmt.Printf("%s:\n", module)
		for _, name := range byModule[module] {
			sig, _ := sigs.Lookup(name)
			if when, pending := reg.Pending(name); pending {
				fmt.Printf("  %-28s %s [not built: %s]\n", name, sig.Doc, when)
				continue
			}
			fmt.Printf("  %-28s %s\n", name, sig.Doc)
		}
	}
	return 0
}

// runnerDoc prints one runner's signature.
func runnerDoc(args *cli.Args) int {
	if len(args.Positional) < 2 {
		cli.Usagef("runner doc needs a name: halostat-hub runner doc manage.up")
	}
	name := args.Positional[1]
	reg := hub.NewRunners()
	sig, ok := reg.Signatures().Lookup(name)
	if !ok {
		cli.Fatalf("%s is not a runner this build ships; `halostat-hub runner list` says what is", name)
	}
	fmt.Print(sig.Describe())
	if when, pending := reg.Pending(name); pending {
		fmt.Printf("\nNot built yet: %s.\n", when)
	}
	return 0
}

var runnerUsage = `halostat-hub runner — run a function on the hub itself

Usage:
  halostat-hub runner <module.function> [args] [key=value]...
  halostat-hub runner list
  halostat-hub runner doc <module.function>

Examples:
  halostat-hub runner manage.status
  halostat-hub runner jobs.lookup_jid 20260823T101500.000000
  halostat-hub runner event.send halostat/deploy/done data='{"version":"1.2"}'

A runner is authorized by the ` + "`runners:`" + ` list of the caller's role, not by
` + "`functions:`" + `, because permission to ask the hub a question and permission
to run a command on every node are different permissions. SPEC 23.5.
`
