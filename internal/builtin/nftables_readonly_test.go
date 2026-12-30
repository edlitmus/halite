package builtin

import (
	"strings"
	"testing"

	"github.com/halostat/halostat/internal/exec"
	"github.com/halostat/halostat/internal/value"
)

// **The read-only nftables functions run nothing but a read.** Every
// mutating function checks the family against nft's six, and every name
// it puts in a script; `nftables.check` and `nftables.list` did not.
// `check` put a free `family` into the `nft --check -f -` script, so a
// newline in it added `include "/etc/shadow"`, and nft quoted the
// file's lines back in the error `check` returns. `list` passed
// `family`, `table` and `chain` to `nft -j list` as arguments, and nft
// joins its arguments into one command line, so `;` in any of them ran
// a second command -- `flush ruleset` from a read-only grant. `check`'s
// comment lookup did the same through `family`. Shown against nftables
// 1.0.2 on Ubuntu 22.04 (DIVERGENCE 5.848).
func TestNFTReadOnlyFunctionsRunNothingElse(t *testing.T) {
	ran := func(c *exec.Context) []string {
		var out []string
		for _, cmd := range c.Runner.(*exec.RecordingRunner).Ran {
			out = append(out, strings.Join(cmd.Argv, " ")+" <<< "+cmd.Stdin)
		}
		return out
	}
	bad := func(s string) bool {
		return strings.Contains(s, "include") || strings.Contains(s, "flush")
	}
	// The registry refuses nftables off Linux before it looks at an
	// argument, so this binds the arguments as the registry does -- the
	// signature's own checks, a choice list among them -- and then calls
	// the function, which runs on every platform the suite does.
	fns := map[string]func(*exec.Context, *value.Map) (any, error){
		"nftables.check": nftCheckFn, "nftables.list": nftListFn,
	}
	call := func(fn string, kv ...any) (*exec.Context, error) {
		c := nftCtx(nil)
		sig, ok := New().Exec.Signatures().Lookup(fn)
		if !ok {
			t.Fatalf("no %s", fn)
		}
		bound, errs := sig.Bind(nil, value.MapOf(kv...))
		if len(errs) > 0 {
			return c, errs[0]
		}
		_, err := fns[fn](c, bound)
		return c, err
	}

	cases := []struct {
		name string
		fn   string
		args []any
	}{
		{"check: a family that includes a file", "nftables.check", []any{
			"family", "inet t c accept\ninclude \"/etc/shadow\"\nadd rule inet",
			"table", "t", "chain", "c", "rule", "accept"}},
		{"check: a family that runs a second command, by the comment lookup", "nftables.check", []any{
			"family", "inet; flush ruleset", "table", "t", "chain", "c", "comment", "x"}},
		{"list: family", "nftables.list", []any{"family", "inet; flush ruleset"}},
		{"list: table", "nftables.list", []any{"family", "inet", "table", "filter; flush ruleset"}},
		{"list: chain", "nftables.list", []any{"family", "inet", "table", "filter", "chain", "input; flush ruleset"}},
		{"list: a family that is not one", "nftables.list", []any{"family", "include"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, err := call(tc.fn, tc.args...)
			for _, r := range ran(c) {
				if bad(r) {
					t.Fatalf("%s reached nft: %q", tc.fn, r)
				}
			}
			if err == nil {
				t.Errorf("%s accepted %v", tc.fn, tc.args)
			}
		})
	}

	// nftListRaw refuses on its own account, so a caller that forgets
	// to check a name -- the mutating functions pass theirs straight
	// through -- still cannot start a second command.
	for _, scope := range [][]string{
		{"ruleset", "inet; flush ruleset"},
		{"chain", "inet", "filter", "input flush"},
		{"table", "inet", `include "/etc/shadow"`},
	} {
		c := nftCtx(nil)
		if _, err := nftListRaw(c, scope...); err == nil {
			t.Errorf("nftListRaw accepted %q", scope)
		}
		if got := ran(c); len(got) != 0 {
			t.Errorf("nftListRaw ran %q", got)
		}
	}

	// And the ordinary calls still reach nft, which is what makes the
	// refusals above mean something.
	c, err := call("nftables.list", "family", "inet", "table", "filter", "chain", "input")
	if got := ran(c); len(got) != 1 || !strings.HasPrefix(got[0], "nft -j list chain inet filter input") {
		t.Errorf("an ordinary list ran %q (err %v)", got, err)
	}
	c, _ = call("nftables.check", "family", "ip", "table", "filter", "chain", "input", "rule", "tcp dport 22 accept")
	if got := ran(c); len(got) != 1 || !strings.Contains(got[0], "add rule ip filter input tcp dport 22 accept") {
		t.Errorf("an ordinary check ran %q", got)
	}
}
