package builtin

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/halostat/halostat/internal/exec"
	"github.com/halostat/halostat/internal/value"
)

// `mdadm`, driven for real against a RAID array built on loopback
// devices.
//
// # Why this needs devices and a gate
//
// md is a kernel subsystem: `mdadm --create` writes superblocks, asks
// device-mapper for a new /dev/md node, and starts a resync thread.
// None of that can be faked, and none of it is namespaced — a new array
// is visible to the whole machine. So this runs only behind
// `HALOSTAT_SYSTEM_LIVE=1` and as root, on a machine that can be thrown
// away, and it builds its members out of files: three loop devices, an
// array across them, torn down whatever the test did.
//
// # What it establishes
//
// The mutating path — `create`, `fail`, `remove`, `add`, `stop`,
// `save_config` — runs against the real mdadm, and every result is
// checked against a fresh `mdadm --detail` / `--examine` / `/proc/mdstat`
// read rather than the module's own answer. `grow` and `assemble --scan`
// are not exercised here: a reshape takes too long for a test and a scan
// touches every superblock on the host.

func liveMdadmRun(c *exec.Context, argv ...string) error {
	res, err := c.Run(exec.Command{Argv: argv, IgnoreExitCode: true})
	if err != nil {
		return fmt.Errorf("%s could not be run: %w", argv[0], err)
	}
	if res.Code != 0 {
		return fmt.Errorf("%s exited %d: %s", argv[0], res.Code, strings.TrimSpace(res.Stderr+res.Stdout))
	}
	return nil
}

type liveMdadmRig struct {
	c       *exec.Context
	r       *Registries
	devices []string
	array   string
}

func liveMdadmSetup(t *testing.T) liveMdadmRig {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skipf("md/RAID is Linux; this is %s", runtime.GOOS)
	}
	if os.Getenv("HALOSTAT_SYSTEM_LIVE") != "1" {
		t.Skip("set HALOSTAT_SYSTEM_LIVE=1 to let this build a RAID array on loop devices")
	}
	if os.Geteuid() != 0 {
		t.Skip("creating an md array needs root")
	}
	c := &exec.Context{}
	for _, tool := range []string{"mdadm", "losetup"} {
		if c.Which(tool) == "" {
			t.Skipf("this host has no `%s`", tool)
		}
	}
	// md personalities are usually autoloaded by mdadm; nudge them in
	// case the runner kernel is stripped.
	_ = liveMdadmRun(c, "modprobe", "md_mod")

	dir := t.TempDir()
	array := "/dev/md/hal" + strconv.Itoa(os.Getpid())

	// Clear any leftover from a crashed run.
	_ = liveMdadmRun(c, "mdadm", "--stop", array)

	var devices []string
	for i := 0; i < 3; i++ {
		img := filepath.Join(dir, fmt.Sprintf("d%d.img", i))
		f, err := os.Create(img)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.Truncate(48 << 20); err != nil {
			f.Close()
			t.Fatal(err)
		}
		f.Close()
		out, err := c.Run(exec.Command{Argv: []string{"losetup", "--find", "--show", img}, IgnoreExitCode: true})
		if err != nil || out.Code != 0 {
			t.Skipf("a loop device could not be attached: %v %s", err, out.Stderr)
		}
		devices = append(devices, strings.TrimSpace(out.Stdout))
	}

	rig := liveMdadmRig{c: c, r: New(), devices: devices, array: array}
	t.Cleanup(func() {
		_ = liveMdadmRun(rig.c, "mdadm", "--stop", rig.array)
		for _, d := range rig.devices {
			_ = liveMdadmRun(rig.c, "mdadm", "--zero-superblock", d)
			if err := liveMdadmRun(rig.c, "losetup", "-d", d); err != nil {
				t.Logf("losetup -d %s left a loop device attached: %v", d, err)
			}
		}
	})
	return rig
}

func TestLiveMdadmBuildsAnArrayARealMdadmReportsBack(t *testing.T) {
	rig := liveMdadmSetup(t)
	r, c := rig.r, rig.c

	call := func(fn string, kv ...any) *value.Map {
		t.Helper()
		args := value.NewMap(len(kv) / 2)
		for i := 0; i+1 < len(kv); i += 2 {
			args.Set(kv[i].(string), kv[i+1])
		}
		out, err := r.Exec.Call(c, fn, args)
		if err != nil {
			t.Fatalf("%s(%v): %v", fn, kv, err)
		}
		m, _ := out.(*value.Map)
		return m
	}
	changed := func(m *value.Map) bool { v, _ := m.GetString("changed"); return v == true }
	detail := func() *value.Map {
		t.Helper()
		out, err := r.Exec.Call(c, "mdadm.detail", value.MapOf("device", rig.array))
		if err != nil {
			t.Fatalf("mdadm.detail: %v", err)
		}
		return out.(*value.Map)
	}

	// create RAID1 with a spare.
	create := call("mdadm.create", "device", rig.array, "level", "1",
		"devices", []any{rig.devices[0], rig.devices[1]}, "spares", []any{rig.devices[2]},
		"metadata", "1.2", "name", "hal"+strconv.Itoa(os.Getpid()))
	if !changed(create) {
		t.Fatalf("create reported no change: %v", create)
	}

	d := detail()
	if lvl, _ := d.GetString("level"); lvl != "raid1" {
		t.Errorf("level = %v", lvl)
	}
	if rd, _ := d.GetString("raid_devices"); rd != int64(2) {
		t.Errorf("raid_devices = %v", rd)
	}
	if sp, _ := d.GetString("spare_devices"); sp != int64(1) {
		t.Errorf("spare_devices = %v", sp)
	}
	mv, _ := d.GetString("members")
	if members, _ := mv.([]any); len(members) != 3 {
		t.Errorf("detail lists %d members, want 3", len(members))
	}

	// list and mdstat see it.
	lv, err := r.Exec.Call(c, "mdadm.list", value.NewMap(0))
	if err != nil {
		t.Fatalf("mdadm.list: %v", err)
	}
	var listed bool
	tag := "hal" + strconv.Itoa(os.Getpid())
	for _, e := range lv.([]any) {
		dev, _ := e.(*value.Map).GetString("device")
		ds, _ := dev.(string)
		if strings.Contains(ds, tag) {
			listed = true
		}
	}
	if !listed {
		t.Errorf("mdadm.list does not show the new array: %v", lv)
	}
	if _, err := r.Exec.Call(c, "mdadm.mdstat", value.NewMap(0)); err != nil {
		t.Errorf("mdadm.mdstat: %v", err)
	}

	// examine a member: its superblock names the same uuid.
	ex, err := r.Exec.Call(c, "mdadm.examine", value.MapOf("device", rig.devices[0]))
	if err != nil {
		t.Fatalf("mdadm.examine: %v", err)
	}
	if has, _ := ex.(*value.Map).GetString("has_superblock"); has != true {
		t.Errorf("examine of a member says it has no superblock: %v", ex)
	}
	exUUID, _ := ex.(*value.Map).GetString("uuid")
	dUUID, _ := d.GetString("uuid")
	if exUUID != dUUID {
		t.Errorf("examine uuid %v != detail uuid %v", exUUID, dUUID)
	}

	// create again: nothing to do.
	if changed(call("mdadm.create", "device", rig.array, "level", "1",
		"devices", []any{rig.devices[0], rig.devices[1]})) {
		t.Error("a second create reported a change")
	}

	// fail, remove, add a member; each checked against a fresh detail.
	call("mdadm.fail", "device", rig.array, "component", rig.devices[0])
	if deg, _ := detail().GetString("degraded"); deg != true {
		t.Errorf("after fail the array is not degraded: %v", detail())
	}
	call("mdadm.remove", "device", rig.array, "component", rig.devices[0])
	if mdadmMemberInDetail(detail(), rig.devices[0]) {
		t.Errorf("%s still in the array after remove", rig.devices[0])
	}
	if changed(call("mdadm.remove", "device", rig.array, "component", rig.devices[0])) {
		t.Error("a second remove reported a change")
	}
	call("mdadm.add", "device", rig.array, "component", rig.devices[0])
	if !mdadmMemberInDetail(detail(), rig.devices[0]) {
		t.Errorf("%s not back in the array after add", rig.devices[0])
	}
	if changed(call("mdadm.add", "device", rig.array, "component", rig.devices[0])) {
		t.Error("a second add reported a change")
	}

	// Let the initial resync finish before asking whether save_config is
	// idempotent.
	//
	// `mdadm --detail --scan` reports a `spares=` count, and that count
	// is *transient*: a freshly created array reports one value while it
	// is building and another once it has settled. Two calls seconds
	// apart really did print
	//
	//	ARRAY /dev/md/halNNN metadata=1.2 spares=2 UUID=...
	//	ARRAY /dev/md/halNNN metadata=1.2 spares=1 UUID=...
	//
	// so save_config wrote a different file each time and this check
	// failed against a module that had done exactly what it was asked.
	// The question it means to ask is whether saving twice over a
	// *settled* array is a no-op.
	//
	// `mdadm --wait` blocks until the resync thread finishes and exits
	// non-zero when there was nothing to wait for, which is not an
	// error here.
	if _, err := c.Run(exec.Command{
		Argv:           []string{"mdadm", "--wait", rig.array},
		IgnoreExitCode: true,
	}); err != nil {
		t.Fatalf("mdadm --wait %s could not be run: %v", rig.array, err)
	}

	// save_config keeps non-ARRAY lines and lists the array.
	conf := filepath.Join(t.TempDir(), "mdadm.conf")
	allowMdadmConfPath(t, conf)
	if err := os.WriteFile(conf, []byte("MAILADDR root\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	call("mdadm.save_config", "path", conf)
	body, _ := os.ReadFile(conf)
	if !strings.Contains(string(body), "MAILADDR root") {
		t.Errorf("save_config dropped the MAILADDR line:\n%s", body)
	}
	if !strings.Contains(string(body), "ARRAY ") {
		t.Errorf("save_config wrote no ARRAY line:\n%s", body)
	}
	if changed(call("mdadm.save_config", "path", conf)) {
		t.Error("a second save_config reported a change")
	}

	// stop, and confirm it is gone.
	if !changed(call("mdadm.stop", "device", rig.array)) {
		t.Error("stop reported no change")
	}
	if _, err := r.Exec.Call(c, "mdadm.detail", value.MapOf("device", rig.array)); err == nil {
		t.Error("mdadm.detail still succeeds after stop")
	}
	if changed(call("mdadm.stop", "device", rig.array)) {
		t.Error("a second stop reported a change")
	}
}

func mdadmMemberInDetail(d *value.Map, dev string) bool {
	mv, _ := d.GetString("members")
	members, _ := mv.([]any)
	for _, m := range members {
		if md, _ := m.(*value.Map).GetString("device"); md == dev {
			return true
		}
	}
	return false
}

// **destroy really destroys**: a real array, its real superblocks, and
// its line in a real mdadm.conf.
//
// This is the one function in the module whose whole purpose is data
// loss, so it is checked against the tool rather than against this
// build's own reader: after it runs, `mdadm --examine` must fail on each
// member, which is mdadm's own way of saying "this device carries no
// array superblock". A member that still examines cleanly would be one
// that quietly rejoins an array on the next boot.
func TestLiveMdadmDestroyRemovesTheArrayAndItsSuperblocks(t *testing.T) {
	rig := liveMdadmSetup(t)
	c, r := rig.c, rig.r

	call := func(fn string, kv ...any) *value.Map {
		t.Helper()
		args := value.NewMap(len(kv) / 2)
		for i := 0; i+1 < len(kv); i += 2 {
			args.Set(kv[i].(string), kv[i+1])
		}
		out, err := r.Exec.Call(c, fn, args)
		if err != nil {
			t.Fatalf("%s(%v): %v", fn, kv, err)
		}
		m, _ := out.(*value.Map)
		return m
	}
	changed := func(m *value.Map) bool { v, _ := m.GetString("changed"); return v == true }

	call("mdadm.create", "device", rig.array, "level", "1",
		"devices", []any{rig.devices[0], rig.devices[1]},
		"metadata", "1.2", "name", "hal"+strconv.Itoa(os.Getpid()))
	if _, err := r.Exec.Call(c, "mdadm.detail", value.MapOf("device", rig.array)); err != nil {
		t.Fatalf("the array was not created: %v", err)
	}

	// A conf carrying this array's line, written by the module itself so
	// the line is spelled the way `--detail --scan` really spells it --
	// which is the case that matters, because that spelling is usually
	// not the device path destroy is given.
	conf := filepath.Join(t.TempDir(), "mdadm.conf")
	allowMdadmConfPath(t, conf)
	if err := os.WriteFile(conf, []byte("MAILADDR root\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	call("mdadm.save_config", "path", conf)
	if body, _ := os.ReadFile(conf); !strings.Contains(string(body), "ARRAY ") {
		t.Fatalf("save_config wrote no ARRAY line to destroy:\n%s", body)
	}

	if !changed(call("mdadm.destroy", "device", rig.array, "path", conf)) {
		t.Error("destroy reported no change against a real array")
	}

	// Gone, by mdadm's account rather than this build's.
	if _, err := r.Exec.Call(c, "mdadm.detail", value.MapOf("device", rig.array)); err == nil {
		t.Error("mdadm.detail still succeeds after destroy")
	}
	for _, d := range rig.devices[:2] {
		if err := liveMdadmRun(c, "mdadm", "--examine", d); err == nil {
			t.Errorf("%s still carries an md superblock after destroy", d)
		}
	}

	// The ARRAY line went and the hand-written line stayed.
	body, _ := os.ReadFile(conf)
	if strings.Contains(string(body), "ARRAY ") {
		t.Errorf("destroy left the ARRAY line behind:\n%s", body)
	}
	if !strings.Contains(string(body), "MAILADDR root") {
		t.Errorf("destroy dropped a line that was not its own:\n%s", body)
	}

	// And again: nothing there, nothing claimed.
	if changed(call("mdadm.destroy", "device", rig.array, "path", conf)) {
		t.Error("a second destroy reported a change")
	}
}

// `create` over a member holding a real filesystem is refused, and
// nothing is created (DIVERGENCE 5.310).
//
// Before 5.310 the only check was `mdadm --examine`, which answers "No
// md superblock detected" for an ext4 disk, and `--run` then told mdadm
// not to ask about the filesystem it had found. This makes the
// filesystem with the real mkfs and asks the real wipefs, and it logs
// wipefs's raw output for a clean and a formatted device: those two
// lines are the fixtures mdadm_test.go is still holding as synthetic,
// and a run of this is how they get captured.
func TestLiveMdadmCreateRefusesAMemberHoldingAFilesystem(t *testing.T) {
	rig := liveMdadmSetup(t)
	c, r := rig.c, rig.r
	if c.Which("mkfs.ext4") == "" || c.Which("wipefs") == "" {
		t.Skip("this host has no mkfs.ext4 or no wipefs")
	}
	if err := liveMdadmRun(c, "mkfs.ext4", "-q", "-F", rig.devices[1]); err != nil {
		t.Fatalf("the filesystem to refuse could not be made: %v", err)
	}
	for _, d := range rig.devices[:2] {
		res, err := c.Run(exec.Command{
			Argv:           []string{"wipefs", "--no-act", "--noheadings", "--output", "TYPE,OFFSET", d},
			IgnoreExitCode: true,
		})
		if err != nil {
			t.Fatalf("wipefs %s: %v", d, err)
		}
		t.Logf("capture: wipefs %s exited %d\nstdout: %q\nstderr: %q", d, res.Code, res.Stdout, res.Stderr)
	}

	_, err := r.Exec.Call(c, "mdadm.create", value.MapOf("device", rig.array, "level", "1",
		"devices", []any{rig.devices[0], rig.devices[1]}))
	if err == nil {
		t.Fatal("create over a member holding ext4 was allowed without force")
	}
	if !strings.Contains(err.Error(), rig.devices[1]) || !strings.Contains(err.Error(), "ext4") {
		t.Errorf("the refusal does not name the device and what is on it: %v", err)
	}
	if _, derr := r.Exec.Call(c, "mdadm.detail", value.MapOf("device", rig.array)); derr == nil {
		t.Error("an array exists after the refusal")
	}
	if err := liveMdadmRun(c, "mdadm", "--examine", rig.devices[0]); err == nil {
		t.Errorf("%s carries an md superblock after a refused create", rig.devices[0])
	}
}
