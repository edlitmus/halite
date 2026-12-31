package main

import (
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/halostat/halostat/internal/apitoken"
	"github.com/halostat/halostat/internal/cli"
	"github.com/halostat/halostat/internal/config"
	"github.com/halostat/halostat/internal/value"
	"path/filepath"
)

// runToken is `halostat-api token <list|show|revoke|prune>`: what an
// operator uses to see who holds authority and to take it away.
func runToken(args *cli.Args) int {
	// Judged before setup opens anything. The unknown-subcommand case
	// used to be a cli.Fatalf at the end of the switch, after the token
	// store had been opened: a typo exited 1, and on a host with no state
	// directory it reported the state directory instead of the typo. The
	// `return 2` after that Fatalf never ran. A command line that was not
	// understood is cli.ExitUsage, whatever the host has on it.
	if len(args.Positional) == 0 {
		fmt.Fprintln(os.Stderr, "halostat-api token needs a subcommand; there are list, show, revoke, and prune")
		return cli.ExitUsage
	}
	// Operands and numbers too, before setup opens the token store --
	// which creates <state_dir>/tokens, as root if that is who ran it.
	// The cases below make the same checks with the same calls, so the
	// two cannot disagree. DIVERGENCE 5.221.
	switch args.Positional[0] {
	case "list":
		cli.IntFlag(args, "limit", 20, 0)
	case "show":
		if len(args.Positional) < 2 {
			cli.Usagef("token show needs a token identifier")
		}
	case "revoke":
		principal := args.Flag("principal", "")
		if len(args.Positional) < 2 && principal == "" {
			cli.Usagef("token revoke needs an identifier, or --principal <method:name>")
		}
		// Tokens are held by `local:alice`, `ldap:alice`, `oidc:...`:
		// the method is part of the principal. A bare `alice` matched
		// none of them and reported "revoked 0 token(s)", which is what
		// the handbook told an operator to type to end an account's
		// access (finding 22 of the 2026-12-10 audit, DIVERGENCE 5.908).
		if principal != "" && !strings.Contains(principal, ":") {
			cli.Usagef("token revoke --principal takes the principal with its method, such as local:%s or ldap:%s; "+
				"%q is held by no token", principal, principal, principal)
		}
	case "prune":
	default:
		fmt.Fprintf(os.Stderr, "halostat-api token has no subcommand %q; there are list, show, revoke, and prune\n",
			args.Positional[0])
		return cli.ExitUsage
	}
	s := setup(args)
	tokens, err := apitoken.Open(
		filepath.Join(s.cfg.String("state_dir", config.DefaultStateDir), "tokens"))
	if err != nil {
		cli.Fatalf("%v", err)
	}
	rest := args.Positional[1:]

	switch args.Positional[0] {
	case "list":
		return tokenList(args, tokens)
	case "show":
		if len(rest) == 0 {
			cli.Usagef("token show needs a token identifier")
		}
		return tokenShow(args, tokens, rest[0])
	case "revoke":
		return tokenRevoke(args, tokens, rest)
	case "prune":
		keep := s.cfg.Duration("token_retention", 30*24*time.Hour)
		n, err := tokens.Prune(keep)
		if err != nil {
			cli.Fatalf("%v", err)
		}
		fmt.Printf("pruned %d expired token(s) older than %s\n", n, keep)
		return 0
	}
	// Unreachable: the subcommand was checked against this same list
	// before setup. Reached only if a name is added to that list without
	// a case here, which should fail loudly rather than exit 0.
	fmt.Fprintf(os.Stderr, "halostat-api token has no subcommand %q\n", args.Positional[0])
	return cli.ExitUsage
}

func tokenList(args *cli.Args, tokens *apitoken.Store) int {
	all, err := tokens.List()
	if err != nil {
		cli.Fatalf("%v", err)
	}
	// 0 is all of them, as the check below reads it.
	limit := cli.IntFlag(args, "limit", 20, 0)
	if limit > 0 && len(all) > limit {
		all = all[:limit]
	}

	format := args.Flag("out", "nested")
	if format != "nested" {
		out := value.NewMap(len(all))
		for _, t := range all {
			out.Set(t.ID, tokenMap(t, time.Now()))
		}
		writeOut(args, out)
		return 0
	}
	if len(all) == 0 {
		fmt.Fprintln(os.Stderr, "no tokens have been issued")
		return 0
	}
	now := time.Now()
	for _, t := range all {
		state := "live"
		if why := t.Why(now); why != "" {
			state = why
		}
		fmt.Printf("%-32s  %-24s  %-10s  %s\n",
			t.ID, t.Principal, state, t.Expires.UTC().Format(time.RFC3339))
	}
	return 0
}

func tokenShow(args *cli.Args, tokens *apitoken.Store, id string) int {
	t, err := tokens.Get(id)
	if err != nil {
		cli.Fatalf("%v", err)
	}
	writeOut(args, tokenMap(t, time.Now()))
	return 0
}

// tokenRevoke withdraws one token, or every token a principal holds.
func tokenRevoke(args *cli.Args, tokens *apitoken.Store, rest []string) int {
	if principal := args.Flag("principal", ""); principal != "" {
		n, err := tokens.RevokePrincipal(principal)
		if err != nil {
			cli.Fatalf("%v", err)
		}
		fmt.Printf("revoked %d token(s) held by %s\n", n, principal)
		return 0
	}
	if len(rest) == 0 {
		cli.Usagef("token revoke needs an identifier, or --principal <name>")
	}
	for _, id := range rest {
		t, err := tokens.Revoke(id)
		if err != nil {
			cli.Fatalf("%v", err)
		}
		fmt.Printf("revoked %s, held by %s\n", t.ID, t.Principal)
	}
	return 0
}

// tokenMap renders a token. The digest is not in it: it is not a
// credential, but it is the one field that would let a stolen listing
// be checked against a guessed secret.
func tokenMap(t *apitoken.Token, now time.Time) *value.Map {
	out := value.NewMap(9)
	out.Set("id", t.ID)
	out.Set("principal", t.Principal)
	if len(t.Roles) > 0 {
		roles := make([]any, len(t.Roles))
		for i, r := range t.Roles {
			roles[i] = r
		}
		out.Set("roles", roles)
	}
	out.Set("issued", t.Issued.UTC().Format(time.RFC3339))
	out.Set("expires", t.Expires.UTC().Format(time.RFC3339))
	if t.IdleFor > 0 {
		out.Set("idle_for", t.IdleFor.String())
		out.Set("idle_expires", t.LastUsed.Add(t.IdleFor).UTC().Format(time.RFC3339))
	}
	if t.SourceCIDR != "" {
		out.Set("source_cidr", t.SourceCIDR)
	}
	if why := t.Why(now); why != "" {
		out.Set("usable", false)
		out.Set("why", why)
	} else {
		out.Set("usable", true)
	}
	return out
}

func writeOut(args *cli.Args, v any) {
	format, err := cli.ParseFormat(args.Flag("out", "nested"))
	if err != nil {
		cli.Fatalf("%v", err)
	}
	if err := cli.Write(os.Stdout, v, format, 2); err != nil {
		cli.Fatalf("%v", err)
	}
}
