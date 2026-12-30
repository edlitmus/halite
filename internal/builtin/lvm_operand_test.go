package builtin

import (
	"slices"
	"strings"
	"testing"

	"github.com/halostat/halostat/internal/exec"
	"github.com/halostat/halostat/internal/states"
	"github.com/halostat/halostat/internal/value"
)

// Every lvm function and state refuses a device, group, volume or filter
// that begins with "-", before anything runs: LVM read it as an option,
// so a principal granted only lvm.vgs could hand root `--config` (finding
// 70 of the 2026-12-10 audit). Walked over the registry, so a function
// added later is held to it without a line here.
func TestNoLVMFunctionOrStatePassesAnOptionShapedOperand(t *testing.T) {
	r := &Registries{Exec: exec.NewRegistry(), States: states.NewRegistry()}
	registerLVM(r)
	const injected = "--config=log{file=/etc/shadow overwrite=1}"
	checked := 0
	for _, name := range r.Exec.Names() {
		sig, _ := r.Exec.Signatures().Lookup(name)
		fn, _ := r.Exec.Func(name)
		for _, p := range sig.Params {
			if !slices.Contains(lvmOperandArgs, p.Name) {
				continue
			}
			rec := &exec.RecordingRunner{}
			c := &exec.Context{Runner: rec, Lookup: func(n string) string { return "/sbin/" + n }}
			args := value.MapOf(p.Name, injected)
			if p.Name == "devices" {
				args = value.MapOf(p.Name, []any{"/dev/sdb", injected})
			}
			_, err := fn(c, args)
			if err == nil || !strings.Contains(err.Error(), "would read as an option") {
				t.Errorf("%s with %s=%q gave %v, want a refusal", name, p.Name, injected, err)
			}
			if ran := rec.RanCommands(); len(ran) != 0 {
				t.Errorf("%s ran %v before refusing", name, ran)
			}
			checked++
		}
	}
	for _, name := range r.States.Names() {
		mod, _ := r.States.Lookup(name)
		rec := &exec.RecordingRunner{}
		c := &exec.Context{Runner: rec, Lookup: func(n string) string { return "/sbin/" + n }}
		res, err := mod.Fn(c, value.MapOf("name", injected))
		if err != nil || res.Succeeded() || !strings.Contains(res.Comment, "would read as an option") {
			t.Errorf("the state %s named %q gave %+v, %v; want a failed result", name, injected, res, err)
		}
		if ran := rec.RanCommands(); len(ran) != 0 {
			t.Errorf("the state %s ran %v before refusing", name, ran)
		}
		checked++
	}
	if checked < 10 {
		t.Fatalf("only %d calls were checked; the registry walk is not reaching lvm", checked)
	}
	t.Logf("checked %d calls", checked)
}
