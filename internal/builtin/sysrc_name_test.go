package builtin

import (
	"testing"

	"github.com/halostat/halostat/internal/exec"
	"github.com/halostat/halostat/internal/value"
)

// **A read of rc.conf cannot write rc.conf** (DIVERGENCE 5.850).
//
// sysrc takes an operand holding `=` as an assignment whether or not `-n`
// is beside it, and writes it unescaped: on FreeBSD 15.1 `sysrc -f F -n
// 'foo=$(id -u)'` wrote `foo="$(id -u)"`, which ran at the next sysrc
// read. `sysrc.get` built exactly that, and `sysrc.absent` read the same
// way before it looked at test mode. A leading `-` is an option instead.
// None of these names may reach sysrc through any function, in test mode
// or out of it. sysrcGet and sysrcAbsent are called directly because the
// registry runs sysrc only on FreeBSD; `sysrc.get` is sysrcGet and nothing
// else.
func TestSysrcNameCannotBecomeAnAssignmentOrAnOption(t *testing.T) {
	bad := []string{
		"foo=$(id -u)",
		`bar=x"; echo pwned; "`,
		"keep_enable=NO",
		"-a",
		"-x",
		"a b",
		"foo\nevil_enable",
		"9lives",
		"",
	}
	for _, name := range bad {
		rec := &exec.RecordingRunner{}
		c := newCtx(false)
		c.Runner = rec
		c.Lookup = func(string) string { return "/usr/sbin/sysrc" }
		if _, _, err := sysrcGet(c, name, "/etc/rc.conf"); err == nil {
			t.Errorf("sysrc.get(%q) was accepted", name)
		}
		for _, test := range []bool{true, false} {
			c.Test = test
			res, err := sysrcAbsent(c, value.MapOf("name", name))
			if err != nil {
				t.Fatal(err)
			}
			if res.Result == nil || *res.Result {
				t.Errorf("sysrc.absent(%q), test=%v: %+v", name, test, res)
			}
		}
		if len(rec.Ran) != 0 {
			t.Errorf("%q reached sysrc: %q", name, rec.RanCommands())
		}
	}

	// An ordinary name still reaches sysrc as `-n <name>`.
	rec := &exec.RecordingRunner{}
	c := newCtx(false)
	c.Runner = rec
	_, _, _ = sysrcGet(c, "ifconfig_em0", "")
	if got := rec.RanCommands(); len(got) != 1 || got[0] != "sysrc -n ifconfig_em0" {
		t.Errorf("sysrc.get(ifconfig_em0) ran %q", got)
	}
}
