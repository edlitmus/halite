//go:debug tlsauth=no256ecc

// Command halostat-api is the HTTP API service. SPEC section 2.2.
//
// It is a separate binary running under a separate account, and it is a
// client of the hub rather than a component of it. In Salt the API process
// loads the central service's own configuration and calls into its
// internals, so an API flaw is a flaw in the central service. Here the API
// is a client with a scoped identity, and its worst case is bounded by its
// RBAC policy. SPEC section 5.2.
//
// This build serves most of SPEC section 22: login, logout, token
// introspection, the module schema, health, the execution endpoints, the
// event stream as SSE and as a WebSocket, signed webhook ingress, and
// the Prometheus exposition. OIDC, LDAP, returners, and the bridge
// protocol are the rest of phase 4.
package main

import (
	"fmt"
	"os"

	"github.com/halostat/halostat/internal/cli"
	"github.com/halostat/halostat/internal/config"
	"github.com/halostat/halostat/internal/version"
)

var usage = `halostat-api — the HTTP API service

Usage:
  halostat-api serve              run the HTTP API
  halostat-api token <subcommand> issued tokens: list, show, revoke, prune
  halostat-api account <sub>      local accounts: hash, list
  halostat-api doctor             check this service and say what to fix
  halostat-api version            print the build identity

Common flags:
  --help               describe the program without running a command
  --config <path>      configuration file, default <root>/api.yaml
  --root <dir>         configuration root, default ` + config.DefaultRoot + `
                       state_dir and the other /var paths do not follow it
  --out <format>       nested (default), json, yaml, or txt

serve flags:
  --listen <addr>      listen address, default :4511
  --tls-cert <path>    the certificate this service presents
  --tls-key <path>     its key
  --hub <address>      the hub this service is a client of
  --pki-dir <dir>      root of the key material, default ` + config.DefaultPKIDir + `;
                       this program keeps its files in <dir>/hub
  --as <name>          which operator certificate to present to the hub
  --cert <path>        an operator certificate, instead of --as
  --key <path>         its key
  --server-name <name> the name to verify in the hub's certificate
  --accounts <path>    the local account file
  --policy <path>      the RBAC policy file
  --log-level <level>  error, warn, info (default), debug, or trace
  --log-fmt <format>   json (default) or console

token flags:
  --limit <n>          how many tokens to list, default 20
  --principal <who>    revoke every token this principal holds, instead
                       of naming one token: local:alice, ldap:alice

account flags:
  --iterations <n>     PBKDF2 cost for a new hash

doctor flags:
  --tls-cert <path>    the certificate this service presents
  --pki-dir <dir>      root of the key material; the operator certificate and
                       the hub's CA are read from <dir>/hub
  --as <name>          which operator certificate to check, default the
                       configured api_operator
  --hub <address>      the hub to ask whether it answers
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(cli.ExitUsage)
	}
	args, err := cli.Parse(os.Args[2:])
	if err != nil {
		// A command line that will not parse is a usage error, as an
		// unknown flag is. DIVERGENCE 5.219.
		cli.Usagef("%v", err)
	}
	// `--help` after any subcommand describes the program rather than
	// running it. A command that opens a listener needs a way to be
	// asked what it is without doing it.
	if args.Help() {
		fmt.Print(usage)
		os.Exit(0)
	}
	cli.RejectUnknownFlags(args, "halostat-api "+os.Args[1], usage)

	switch os.Args[1] {
	case "version", "--version", "-v":
		fmt.Println(version.Full("halostat-api"))
	case "help", "--help", "-h":
		fmt.Print(usage)
	case "serve":
		os.Exit(runServe(args))
	case "token":
		os.Exit(runToken(args))
	case "account":
		os.Exit(runAccount(args))
	case "doctor":
		os.Exit(runDoctor(args))
	case "policy":
		cli.Fatalf("the policy is the hub's; `halostat-hub policy show` and " +
			"`halostat-hub policy test` read the same file this service does.")
	default:
		fmt.Fprintf(os.Stderr, "halostat-api: unknown subcommand %q\n\n%s", os.Args[1], usage)
		os.Exit(cli.ExitUsage)
	}
}
