package main

import (
	"fmt"
	"os"
	"sort"

	"github.com/halostat/halostat/internal/cli"
	"github.com/halostat/halostat/internal/fileserver"
)

const extensionsUsage = `halostat-hub extensions — the signed extensions this hub runs

Usage:
  halostat-hub extensions list                 what is installed, and what it provides
  halostat-hub extensions sync                 fetch _ext/ from the tree into the cache
  halostat-hub extensions run <path> [<fn>]    run one straight from a path, for writing it
  halostat-hub extensions verify <path>        check one against the protocol
  halostat-hub extensions key create <name>    make a key to sign extensions with
  halostat-hub extensions sign <dir> --name <n> --exe <file> --key <k>
                                             sign a bundle, and optionally publish it

Synchronization fetches and does not load. What this hub runs does not
change until it is restarted, so publishing an extension into the tree
cannot change a running hub behaviour (SPEC section 24.5).

run starts the file where it lies: no bundle, no signature, no cache,
no restart. It is the loop for writing an extension, and it is not how
one reaches a node -- it verifies nothing about where the file came
from. docs/extensions.md walks through the packaging that does.

Flags for sync and list:
  --env <name>       the environment to read _ext/ from, default base

verify drives a candidate through the protocol deliberately -- a good
call, a call that cannot succeed, a version it should refuse, a shutdown
it should honour -- and reports each rule by name with what happened and
why the rule is there. It is what an extension written in another
language has to be checked against, because the host is written to run
extensions rather than to diagnose them.

key create writes <pki_dir>/hub/extension-<name>.key, readable by its owner
alone, refuses to replace one, and prints the extension_trust_keys lines
the hub and the nodes need: one per key, the P-384 key and the ML-DSA-87
key. sign signs the executable in <dir> with a
key named that way, or with --key <path>, writing manifest.json and
manifest.sig beside it, and prints the extension_pins entry to add.
Neither opens the hub's state: run them on a machine that is not the
hub, because a hub holding the key verifies its own signatures.

Flags for sign:
  --name <name>      the extension's name
  --exe <file>       the executable, relative to <dir>
  --key <name|path>  the signing key: a name from key create, or a path
  --ext-version <v>  the extension's version, default 1.0.0
  --kind <kind>      module, pillar, returner, ...; default module
  --declares <list>  what it needs, comma separated: network, root
  --platform <os/arch>  checked against the executable; read from it when absent
  --publish <tree>   copy the signed bundle to <tree>/_ext/<name>/<version>/,
                     which must not exist yet
Flags for key create:
  --out <path>       write the key here instead
  --key-algorithm <a>  ecdsa-p384+ml-dsa-87 (the default: a P-384 key and
                     an ML-DSA-87 key in one file), or ecdsa-p384 alone

Flags for run and verify:
  --kwargs <json>    keyword arguments for the call
  --args <json>      positional arguments
  --kind <kind>      the kind the host asks for; empty accepts any
  --node-id <id>     what the call context says, default dev
  --env <name>       what the call context says, default base
  --test             a run that must change nothing
  --timeout <dur>    how long one call may take, default 60s; for verify,
                     one exchange with a running extension, default 10s
  --sandbox          apply the confinement a node would
  --declare <list>   what --sandbox grants: network, root
  --user <name>      the account --sandbox drops to
  --group <name>     its group
  --json             print only the result, or the rules as JSON
  --function <name>  the function verify calls; empty takes the first announced

Flags for verify alone:
  --start-timeout <dur>  the first answer of each session, whose wait includes
                         starting the process, default 30s
`

// runExtensions is the hub's side of SPEC 24.5.
func runExtensions(args *cli.Args) int {
	if len(args.Positional) == 0 {
		fmt.Fprint(os.Stderr, extensionsUsage)
		return cli.ExitUsage
	}
	sub := args.Positional[0]
	if sub == "help" || sub == "--help" || sub == "-h" {
		fmt.Print(extensionsUsage)
		return 0
	}
	// run reads no configuration: it starts a file and speaks to it,
	// which is the whole point of having it. Dispatched before the
	// configuration is loaded so that an author with no hub.yaml -- who
	// is most authors -- can use it.
	if sub == "run" {
		return runExtensionDirectly(args)
	}
	if sub == "verify" {
		return verifyExtension(args)
	}

	// Not openHub: that resolves the enrollment CA, and these commands
	// have nothing to do with one. A hub whose CA has not been created
	// yet -- which is every hub before its first `serve` -- could
	// otherwise not fetch the extensions it is about to need.
	//
	// Opened inside each case rather than before the switch, so that a
	// subcommand that is neither is refused before openHubForConfig opens
	// the log file -- as root, usually, in a directory the hub's account
	// has to write. DIVERGENCE 5.220 did this for keys and jobs.
	switch sub {
	case "key":
		return extensionsKeyCreate(args)
	case "sign":
		return extensionsSign(args)
	case "list":
		return extensionsList(openHubForConfig(args))
	case "sync":
		return extensionsSync(openHubForConfig(args), args.Flag("env", "base"))
	default:
		fmt.Fprintf(os.Stderr, "halostat-hub extensions: unknown subcommand %q\n\n%s", sub, extensionsUsage)
		return cli.ExitUsage
	}
}

// extensionsList reports what the cache holds.
//
// Read from the cache rather than from the tree, and verified on the
// way, so this answers "what would this hub run" rather than "what has
// somebody published".
func extensionsList(h *hubContext) int {
	runtime := h.openExtensions()
	defer runtime.Close()

	names := runtime.Names()
	if len(names) == 0 {
		fmt.Printf("No extensions are installed in %s.\n", h.extensionDir())
		return 0
	}
	sort.Strings(names)
	for _, name := range names {
		loaded, ok := runtime.Get(name)
		if !ok {
			continue
		}
		m := loaded.Bundle.Manifest
		fmt.Printf("%s %s (%s)\n", m.Name, m.Version, m.Kind)
		if len(m.Declares) > 0 {
			fmt.Printf("  declares: %v\n", m.Declares)
		}
		// The handshake is what says which functions it really has; the
		// manifest says what it is allowed to need. Starting one here
		// costs a process and answers the question the operator asked.
		if err := h.warmExtension(loaded); err != nil {
			fmt.Printf("  does not start: %v\n", err)
			continue
		}
		for _, sig := range loaded.Functions {
			fmt.Printf("  %s()\n", sig.Function)
		}
	}
	return 0
}

// extensionsSync fetches bundles out of the tree.
func extensionsSync(h *hubContext, env string) int {
	roots := h.cfg.Roots("file_roots")
	if len(roots) == 0 {
		fmt.Fprintln(os.Stderr,
			"halostat-hub extensions sync: no file_roots, so there is no tree to read `_ext/` from")
		return 1
	}
	report, err := h.syncExtensions(fileserver.NewRoots(roots), env)
	if err != nil {
		fmt.Fprintf(os.Stderr, "halostat-hub extensions sync: %v\n", err)
		return 1
	}
	for _, e := range report.Errors {
		fmt.Fprintf(os.Stderr, "  %s\n", e)
	}
	if len(report.Changes) == 0 {
		fmt.Printf("Nothing under _ext/ in %s.\n", env)
		return 0
	}
	for _, c := range report.Changes {
		switch c.Status {
		case "refused":
			fmt.Printf("  refused   %s %s: %s\n", c.Name, c.Version, c.Reason)
		case "fetched":
			// The signing root is printed because it is what an operator
			// copies into `extension_pins`, and having to go and find
			// it is why pins get left unset.
			fmt.Printf("  fetched   %s %s\n            root: %s\n", c.Name, c.Version, c.Root)
		default:
			fmt.Printf("  unchanged %s %s\n", c.Name, c.Version)
		}
	}
	if report.Changed() {
		fmt.Println("\nFetched, not loaded. Restart the hub to run what was fetched.")
	}
	if len(report.Errors) > 0 {
		return 1
	}
	return 0
}
