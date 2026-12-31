package builtin

import (
	"strings"
	"testing"

	"github.com/halostat/halostat/internal/exec"
	"github.com/halostat/halostat/internal/value"
)

// **sysctl.get reads; it cannot be made to write** (DIVERGENCE 5.849).
//
// The name became the operand of `sysctl -n`, and sysctl(8) reads an
// operand holding `=` as an assignment whether or not `-n` is beside it:
// FreeBSD 15.1 tried to set kern.ipc.somaxconn when asked for `sysctl -n
// kern.ipc.somaxconn=1023`. A leading `-` is a flag instead of a name.
// `sysctl.get` declares no privilege and no mutation, so a role granted
// only it could set kernel.core_pattern as root. Each of these must be
// refused before anything runs, through every function that hands a name
// to sysctl.
func TestSysctlNameCannotBecomeAnAssignmentOrAFlag(t *testing.T) {
	r := New()
	bad := []string{
		"kernel.core_pattern=|/tmp/x",
		"kern.ipc.somaxconn=1023",
		"-a",
		"-p/etc/sysctl.conf",
		"-w",
		"vm.swappiness 10",
		"vm.swappiness\tkernel.x",
		"",
	}
	for _, name := range bad {
		for _, call := range []struct {
			fn   string
			args *value.Map
		}{
			{"sysctl.get", value.MapOf("name", name)},
			{"sysctl.assign", value.MapOf("name", name, "value", "1")},
		} {
			rec := &exec.RecordingRunner{}
			c := newCtx(false)
			c.Runner = rec
			if _, err := r.Exec.Call(c, call.fn, call.args); err == nil {
				t.Errorf("%s(%q) was accepted", call.fn, name)
			}
			if len(rec.Ran) != 0 {
				t.Errorf("%s(%q) ran %q", call.fn, name, rec.RanCommands())
			}
		}
		if name == "" {
			continue // the state refuses an empty name with its own message
		}
		rec := &exec.RecordingRunner{}
		c := newCtx(false)
		c.Runner = rec
		res, err := sysctlPresent(c, value.MapOf("name", name, "value", "1",
			"config", t.TempDir()+"/sysctl.conf"))
		if err != nil {
			t.Fatal(err)
		}
		if res.Result == nil || *res.Result {
			t.Errorf("sysctl.present(%q) was accepted: %+v", name, res)
		}
		if len(rec.Ran) != 0 {
			t.Errorf("sysctl.present(%q) ran %q", name, rec.RanCommands())
		}
	}

	// And the names a fleet uses still reach sysctl, in both spellings
	// Linux accepts and with the glob FreeBSD's tree uses.
	for _, name := range []string{"vm.swappiness", "net/ipv4/ip_forward",
		"kern.ipc.somaxconn", "net.ipv4.conf.eth0-1.rp_filter", "dev.cpu.0.freq_levels"} {
		rec := &exec.RecordingRunner{}
		c := newCtx(false)
		c.Runner = rec
		_, _ = r.Exec.Call(c, "sysctl.get", value.MapOf("name", name))
		if got := strings.Join(rec.RanCommands(), "|"); got != "sysctl -n "+name {
			t.Errorf("sysctl.get(%q) ran %q", name, got)
		}
	}
}
