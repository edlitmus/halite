package builtin

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/halostat/halostat/internal/exec"
	"github.com/halostat/halostat/internal/value"
)

// A real `mdadm --detail` of a RAID1 with one spare, mid-resync.
const mdadmDetailSample = `/dev/md/haltest:
           Version : 1.2
     Creation Time : Thu Sep 10 15:48:34 2026
        Raid Level : raid1
        Array Size : 64512 (63.00 MiB 66.06 MB)
     Used Dev Size : 64512 (63.00 MiB 66.06 MB)
      Raid Devices : 2
     Total Devices : 3
       Persistence : Superblock is persistent

       Update Time : Thu Sep 10 15:48:34 2026
             State : clean, resyncing
    Active Devices : 2
   Working Devices : 3
    Failed Devices : 0
     Spare Devices : 1

Consistency Policy : resync

     Resync Status : 27% complete

              Name : system76-pc:haltest  (local to host system76-pc)
              UUID : a7c391aa:e9796964:1cb84fce:57ea8d28
            Events : 4

    Number   Major   Minor   RaidDevice State
       0       7        4        0      active sync   /dev/loop4
       1       7        7        1      active sync   /dev/loop7

       2       7        8        -      spare   /dev/loop8
`

// A degraded array: one slot removed, one member faulty.
const mdadmDetailDegraded = `/dev/md127:
        Raid Level : raid1
      Raid Devices : 2
     Total Devices : 2
             State : clean, degraded
    Active Devices : 1
   Working Devices : 1
    Failed Devices : 1
     Spare Devices : 0
              UUID : deadbeef:deadbeef:deadbeef:deadbeef

    Number   Major   Minor   RaidDevice State
       -       0        0        0      removed
       1       7        7        1      active sync   /dev/loop7

       0       7        4        -      faulty   /dev/loop4
`

const mdadmMdstatSample = `Personalities : [raid0] [raid1]
md127 : active raid1 loop8[2](S) loop7[1] loop4[0]
      64512 blocks super 1.2 [2/1] [_U]
      [===>.................]  recovery = 18.8% (12288/64512) finish=0.0min speed=12288K/sec

md0 : active raid0 sdb[1] sda[0]
      2097152 blocks super 1.2 512k chunks

unused devices: <none>
`

func TestMdadmParsesDetail(t *testing.T) {
	a := mdadmParseDetail(mdadmDetailSample)
	if a.Level != "raid1" {
		t.Errorf("level = %q", a.Level)
	}
	if a.State != "clean, resyncing" {
		t.Errorf("state = %q", a.State)
	}
	if a.Name != "system76-pc:haltest" {
		t.Errorf("name = %q (the parenthetical should be stripped)", a.Name)
	}
	if a.UUID != "a7c391aa:e9796964:1cb84fce:57ea8d28" {
		t.Errorf("uuid = %q", a.UUID)
	}
	if a.RaidDevices != 2 || a.TotalDevices != 3 || a.SpareDevices != 1 {
		t.Errorf("counts: raid=%d total=%d spare=%d", a.RaidDevices, a.TotalDevices, a.SpareDevices)
	}
	if a.ArraySizeKB != 64512 {
		t.Errorf("array size kb = %d", a.ArraySizeKB)
	}
	if a.ResyncAction != "resync" || !strings.Contains(a.ResyncPct, "27%") {
		t.Errorf("resync: action=%q pct=%q", a.ResyncAction, a.ResyncPct)
	}
	if len(a.Members) != 3 {
		t.Fatalf("parsed %d members, want 3: %+v", len(a.Members), a.Members)
	}
	if a.Members[0].Device != "/dev/loop4" || a.Members[0].State != "active sync" || a.Members[0].RaidDevice != "0" {
		t.Errorf("member 0 = %+v", a.Members[0])
	}
	if a.Members[2].Device != "/dev/loop8" || a.Members[2].State != "spare" || a.Members[2].RaidDevice != "-" {
		t.Errorf("spare member = %+v", a.Members[2])
	}
}

func TestMdadmParsesDetailDegraded(t *testing.T) {
	a := mdadmParseDetail(mdadmDetailDegraded)
	if a.State != "clean, degraded" {
		t.Errorf("state = %q", a.State)
	}
	v := mdadmDetailValue(a)
	if deg, _ := v.GetString("degraded"); deg != true {
		t.Error("a 'clean, degraded' array is not reported as degraded")
	}
	if len(a.Members) != 3 {
		t.Fatalf("parsed %d members, want 3 (removed + active + faulty)", len(a.Members))
	}
	// The `removed` slot has no device path.
	var removed, faulty *mdadmMemberInfo
	for i := range a.Members {
		switch {
		case a.Members[i].State == "removed":
			removed = &a.Members[i]
		case strings.Contains(a.Members[i].State, "faulty"):
			faulty = &a.Members[i]
		}
	}
	if removed == nil || removed.Device != "" {
		t.Errorf("removed slot = %+v", removed)
	}
	if faulty == nil || faulty.Device != "/dev/loop4" {
		t.Errorf("faulty member = %+v", faulty)
	}
}

func TestMdadmParsesMdstat(t *testing.T) {
	arrays := mdadmParseMdstat(mdadmMdstatSample)
	if len(arrays) != 2 {
		t.Fatalf("parsed %d arrays, want 2", len(arrays))
	}
	md127 := arrays[0]
	if md127.Device != "/dev/md127" || md127.State != "active" || md127.Personality != "raid1" {
		t.Errorf("md127 = %+v", md127)
	}
	if len(md127.Members) != 3 {
		t.Fatalf("md127 has %d members, want 3", len(md127.Members))
	}
	spare := mdadmMemberSpecValue(md127.Members[0])
	if n, _ := spare.GetString("name"); n != "loop8" {
		t.Errorf("first member name = %v", n)
	}
	if s, _ := spare.GetString("spare"); s != true {
		t.Errorf("loop8[2](S) is not reported as a spare: %v", spare)
	}
	total, active, ok := mdadmParseUpCount(md127.BlocksLine)
	if !ok || total != 2 || active != 1 {
		t.Errorf("up count = %d/%d (ok=%v), want 2/1", active, total, ok)
	}
	if !strings.Contains(md127.Progress, "18.8%") {
		t.Errorf("progress = %q", md127.Progress)
	}

	// The RAID0 has no redundancy and no progress line.
	md0 := arrays[1]
	if md0.Personality != "raid0" || md0.Progress != "" {
		t.Errorf("md0 = %+v", md0)
	}
}

func TestMdadmCreateArgv(t *testing.T) {
	argv, err := mdadmCreateArgv(mdadmCreateOpts{
		Device: "/dev/md0", Level: "1",
		Devices:  []string{"/dev/sda", "/dev/sdb"},
		Spares:   []string{"/dev/sdc"},
		Metadata: "1.2", Name: "data",
	})
	if err != nil {
		t.Fatal(err)
	}
	want := "mdadm --create /dev/md0 --run --level=1 --raid-devices=2 --spare-devices=1 --metadata=1.2 --name=data /dev/sda /dev/sdb /dev/sdc"
	if got := strings.Join(argv, " "); got != want {
		t.Errorf("create argv =\n  %s\nwant\n  %s", got, want)
	}
	if _, err := mdadmCreateArgv(mdadmCreateOpts{Device: "/dev/md0", Devices: []string{"/dev/sda"}}); err == nil {
		t.Error("create with no level was accepted")
	}
	if _, err := mdadmCreateArgv(mdadmCreateOpts{Device: "/dev/md0", Level: "1"}); err == nil {
		t.Error("create with no devices was accepted")
	}
}

func TestMdadmGrowArgv(t *testing.T) {
	argv, _ := mdadmGrowArgv("/dev/md0", 3, "")
	if got := strings.Join(argv, " "); got != "mdadm --grow /dev/md0 --raid-devices=3" {
		t.Errorf("grow argv = %q", got)
	}
	argv, _ = mdadmGrowArgv("/dev/md0", 0, "max")
	if got := strings.Join(argv, " "); got != "mdadm --grow /dev/md0 --size=max" {
		t.Errorf("grow --size argv = %q", got)
	}
	if _, err := mdadmGrowArgv("/dev/md0", 0, ""); err == nil {
		t.Error("grow with nothing to do was accepted")
	}
}

func TestMdadmLevelName(t *testing.T) {
	for in, want := range map[string]string{"1": "raid1", "10": "raid10", "raid5": "raid5", "": ""} {
		if got := mdadmLevelName(in); got != want {
			t.Errorf("mdadmLevelName(%q) = %q, want %q", in, got, want)
		}
	}
}

// ---- behaviour, scripted runner ----

func mdadmCtx(responses map[string]exec.Result) *exec.Context {
	return &exec.Context{
		Runner: &exec.RecordingRunner{Responses: responses},
		Lookup: func(name string) string { return "/usr/sbin/" + name },
	}
}

func TestMdadmCreateRefusesAnExistingArray(t *testing.T) {
	detail := (exec.Command{Argv: []string{"mdadm", "--detail", "/dev/md0"}}).String()
	c := mdadmCtx(map[string]exec.Result{detail: {Stdout: mdadmDetailSample}})
	out, err := mdadmCreateFn(c, value.MapOf(
		"device", "/dev/md0", "level", "1", "devices", []any{"/dev/sda", "/dev/sdb"}))
	if err != nil {
		t.Fatal(err)
	}
	if changed, _ := out.(*value.Map).GetString("changed"); changed != false {
		t.Errorf("create over an existing array reported a change: %v", out)
	}
	for _, ran := range c.Runner.(*exec.RecordingRunner).RanCommands() {
		if strings.Contains(ran, "--create") {
			t.Errorf("create ran %q for an array that already exists", ran)
		}
	}
}

func TestMdadmCreateRefusesAMemberWithASuperblock(t *testing.T) {
	detail := (exec.Command{Argv: []string{"mdadm", "--detail", "/dev/md0"}}).String()
	examine := (exec.Command{Argv: []string{"mdadm", "--examine", "--export", "/dev/sda"}}).String()
	c := mdadmCtx(map[string]exec.Result{
		detail:  {Code: 1, Stderr: "mdadm: cannot open /dev/md0: No such file or directory"},
		examine: {Stdout: "MD_LEVEL=raid1\nMD_UUID=x\n"},
	})
	_, err := mdadmCreateFn(c, value.MapOf(
		"device", "/dev/md0", "level", "1", "devices", []any{"/dev/sda", "/dev/sdb"}))
	if err == nil {
		t.Fatal("create over a device with an md superblock was allowed without force")
	}
	if !strings.Contains(err.Error(), "md superblock") {
		t.Errorf("the refusal does not explain: %v", err)
	}

	// With force it goes ahead (test mode).
	c2 := mdadmCtx(map[string]exec.Result{
		detail:  {Code: 1, Stderr: "mdadm: cannot open /dev/md0: No such file or directory"},
		examine: {Stdout: "MD_LEVEL=raid1\n"},
	})
	c2.Test = true
	out, err := mdadmCreateFn(c2, value.MapOf(
		"device", "/dev/md0", "level", "1", "devices", []any{"/dev/sda", "/dev/sdb"}, "force", true))
	if err != nil {
		t.Fatalf("forced create: %v", err)
	}
	if changed, _ := out.(*value.Map).GetString("changed"); changed != true {
		t.Errorf("a forced create in test mode predicted no change: %v", out)
	}
}

func TestMdadmStopIsIdempotent(t *testing.T) {
	detail := (exec.Command{Argv: []string{"mdadm", "--detail", "/dev/md9"}}).String()
	c := mdadmCtx(map[string]exec.Result{
		detail: {Code: 1, Stderr: "mdadm: cannot open /dev/md9: No such file or directory"},
	})
	out, err := mdadmStopFn(c, value.MapOf("device", "/dev/md9"))
	if err != nil {
		t.Fatal(err)
	}
	if changed, _ := out.(*value.Map).GetString("changed"); changed != false {
		t.Errorf("stopping a non-running array reported a change: %v", out)
	}
	for _, ran := range c.Runner.(*exec.RecordingRunner).RanCommands() {
		if strings.Contains(ran, "--stop") {
			t.Errorf("stop ran %q against an array that was not running", ran)
		}
	}
}

func TestMdadmRefusesWithoutTheTool(t *testing.T) {
	c := &exec.Context{Runner: &exec.RecordingRunner{}, Lookup: func(string) string { return "" }}
	if _, err := mdadmList(c); err == nil || !strings.Contains(err.Error(), "mdadm") {
		t.Errorf("the refusal does not name the package: %v", err)
	}
	if _, err := mdadmDetail(c, "/dev/md0"); err == nil || !strings.Contains(err.Error(), "mdadm") {
		t.Errorf("detail's refusal does not name the package: %v", err)
	}
}

func TestMdadmRefusesOnANonLinuxPlatform(t *testing.T) {
	if runtime.GOOS == "linux" {
		t.Skip("this is about the platforms mdadm is not declared for")
	}
	_, err := New().Exec.Call(&exec.Context{}, "mdadm.list", value.NewMap(0))
	if err == nil || !strings.Contains(err.Error(), "this node is "+runtime.GOOS) {
		t.Errorf("mdadm.list did not refuse by platform: %v", err)
	}
}

// ---- destroy ----

// destroy reads the members before stopping, then zeroes them.
//
// The order is the whole point: after `--stop` there is no `--detail` to
// ask what belonged to the array, so a destroy that stopped first would
// have nothing left to zero.
func TestMdadmDestroyStopsThenZeroesTheMembersItRead(t *testing.T) {
	detail := (exec.Command{Argv: []string{"mdadm", "--detail", "/dev/md0"}}).String()
	c := mdadmCtx(map[string]exec.Result{detail: {Stdout: mdadmDetailSample}})

	out, err := mdadmDestroyFn(c, value.MapOf("device", "/dev/md0", "path", ""))
	if err != nil {
		t.Fatal(err)
	}
	if changed, _ := out.(*value.Map).GetString("changed"); changed != true {
		t.Errorf("destroying a real array reported no change: %v", out)
	}

	var stopped, zeroed string
	for _, ran := range c.Runner.(*exec.RecordingRunner).RanCommands() {
		switch {
		case strings.Contains(ran, "--stop"):
			stopped = ran
		case strings.Contains(ran, "--zero-superblock"):
			zeroed = ran
		}
	}
	if stopped == "" {
		t.Error("destroy never stopped the array")
	}
	if zeroed == "" {
		t.Fatal("destroy never zeroed any superblock")
	}
	// Every member the fixture lists, including the spare: they all
	// carry a superblock naming this array.
	for _, member := range []string{"/dev/loop4", "/dev/loop7", "/dev/loop8"} {
		if !strings.Contains(zeroed, member) {
			t.Errorf("%q does not zero %s, which is a member of the array", zeroed, member)
		}
	}
}

// A stop that fails zeroes nothing.
//
// This is the guard that matters. Zeroing the superblocks of an array
// that is still running -- because it is mounted, say, which is exactly
// why a stop fails -- destroys a live filesystem under itself. Salt's
// `raid.destroy` has the same condition and it is worth keeping.
func TestMdadmDestroyZeroesNothingWhenTheStopFails(t *testing.T) {
	detail := (exec.Command{Argv: []string{"mdadm", "--detail", "/dev/md0"}}).String()
	stop := (exec.Command{Argv: []string{"mdadm", "--stop", "/dev/md0"}}).String()
	c := mdadmCtx(map[string]exec.Result{
		detail: {Stdout: mdadmDetailSample},
		stop:   {Code: 1, Stderr: "mdadm: Cannot get exclusive access to /dev/md0: perhaps a running process, mounted filesystem or active volume group?"},
	})

	if _, err := mdadmDestroyFn(c, value.MapOf("device", "/dev/md0", "path", "")); err == nil {
		t.Error("a failed stop was not reported as an error")
	}
	for _, ran := range c.Runner.(*exec.RecordingRunner).RanCommands() {
		if strings.Contains(ran, "--zero-superblock") {
			t.Errorf("superblocks were zeroed after a stop that failed: %q", ran)
		}
	}
}

// Test mode runs nothing at all.
func TestMdadmDestroyInTestModeTouchesNothing(t *testing.T) {
	detail := (exec.Command{Argv: []string{"mdadm", "--detail", "/dev/md0"}}).String()
	c := mdadmCtx(map[string]exec.Result{detail: {Stdout: mdadmDetailSample}})
	c.Test = true

	out, err := mdadmDestroyFn(c, value.MapOf("device", "/dev/md0", "path", ""))
	if err != nil {
		t.Fatal(err)
	}
	if changed, _ := out.(*value.Map).GetString("changed"); changed != true {
		t.Errorf("test mode did not predict a change: %v", out)
	}
	for _, ran := range c.Runner.(*exec.RecordingRunner).RanCommands() {
		if strings.Contains(ran, "--stop") || strings.Contains(ran, "--zero-superblock") {
			t.Errorf("test mode ran %q", ran)
		}
	}
}

// Destroying an array that is not there converges rather than failing.
func TestMdadmDestroyOnAnArrayThatIsGoneIsNotAnError(t *testing.T) {
	detail := (exec.Command{Argv: []string{"mdadm", "--detail", "/dev/md0"}}).String()
	c := mdadmCtx(map[string]exec.Result{
		detail: {Code: 1, Stderr: "mdadm: cannot open /dev/md0: No such file or directory"},
	})

	out, err := mdadmDestroyFn(c, value.MapOf("device", "/dev/md0", "path", ""))
	if err != nil {
		t.Fatalf("destroying an absent array was an error: %v", err)
	}
	if changed, _ := out.(*value.Map).GetString("changed"); changed != false {
		t.Errorf("destroying an absent array reported a change: %v", out)
	}
}

// The ARRAY line is matched by UUID as well as by device path.
//
// `save_config` writes whatever `mdadm --detail --scan` printed, and
// that names an array by whichever path it resolved -- usually
// /dev/md/<name> when the array has a name, not the /dev/mdN an operator
// passes to destroy. Salt matches on the device path alone and would
// leave this line behind.
func TestTheConfEntryIsFoundByUUIDWhenThePathDiffers(t *testing.T) {
	const uuid = "a7c391aa:e9796964:1cb84fce:57ea8d28"
	line := "ARRAY /dev/md/haltest metadata=1.2 spares=1 UUID=" + uuid

	if !mdadmConfLineNames(line, "/dev/md0", uuid) {
		t.Error("the line was not matched by its UUID, and its path is not the one destroy was given")
	}
	if !mdadmConfLineNames(line, "/dev/md/haltest", "") {
		t.Error("the line was not matched by its own device path")
	}
	// Another array's line stays put.
	other := "ARRAY /dev/md1 metadata=1.2 UUID=ffffffff:ffffffff:ffffffff:ffffffff"
	if mdadmConfLineNames(other, "/dev/md0", uuid) {
		t.Error("a different array's line was matched")
	}
	// And non-ARRAY lines are never touched.
	for _, keep := range []string{"MAILADDR root", "", "# a comment", "DEVICE partitions"} {
		if mdadmConfLineNames(keep, "/dev/md0", uuid) {
			t.Errorf("%q was matched as an ARRAY line", keep)
		}
	}
}

// Dropping the entry keeps every other line, and says when there was
// nothing to drop.
func TestDroppingTheConfEntryKeepsEverythingElse(t *testing.T) {
	const uuid = "a7c391aa:e9796964:1cb84fce:57ea8d28"
	dir := t.TempDir()
	path := filepath.Join(dir, "mdadm.conf")
	body := "MAILADDR root\n" +
		"ARRAY /dev/md/haltest metadata=1.2 UUID=" + uuid + "\n" +
		"ARRAY /dev/md1 metadata=1.2 UUID=ffffffff:ffffffff:ffffffff:ffffffff\n"
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}

	dropped, err := mdadmDropConfEntry(path, "/dev/md0", uuid, false)
	if err != nil {
		t.Fatal(err)
	}
	if !dropped {
		t.Fatal("the entry was not found")
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(got), uuid) {
		t.Errorf("the array's own line survived:\n%s", got)
	}
	for _, keep := range []string{"MAILADDR root", "/dev/md1"} {
		if !strings.Contains(string(got), keep) {
			t.Errorf("%q was dropped along with it:\n%s", keep, got)
		}
	}

	// A second call finds nothing, which is what makes destroy idempotent.
	if dropped, err := mdadmDropConfEntry(path, "/dev/md0", uuid, false); err != nil || dropped {
		t.Errorf("a second drop = %v, %v; want false, nil", dropped, err)
	}
}

// A node with no mdadm.conf is not an error.
func TestDroppingTheConfEntryWithNoConfigAtAll(t *testing.T) {
	if dropped, err := mdadmDropConfEntry("", "/dev/md0", "", false); err != nil || dropped {
		t.Errorf("an empty path = %v, %v; want false, nil", dropped, err)
	}
	missing := filepath.Join(t.TempDir(), "nothing-here.conf")
	if dropped, err := mdadmDropConfEntry(missing, "/dev/md0", "", false); err != nil || dropped {
		t.Errorf("a missing file = %v, %v; want false, nil", dropped, err)
	}
}

// ---- create: what is already on the members (DIVERGENCE 5.310) ----
//
// **Every wipefs output below is SYNTHETIC.** No captured `wipefs` output
// exists in this repository yet; these strings are written to the shape
// `--noheadings --output TYPE,OFFSET` is documented to print, and the
// module deliberately reads only "empty or not" from it, so a column
// layout that turns out different cannot make a found signature pass.
// The "No md superblock detected" stderr is the substring the module has
// matched since 5.53; the line around it is written here, not captured.
// DIVERGENCE 5.310 lists what a lab run must capture to replace them.

const (
	mdadmTestNoArray    = "mdadm: cannot open /dev/md0: No such file or directory"
	mdadmTestNoSuper    = "mdadm: No md superblock detected on %s."
	mdadmTestWipefsExt4 = "ext4 0x438\n" // synthetic
	mdadmTestWipefsGPT  = "gpt  0x200\nPMBR 0x1fe\n"
)

func mdadmGuardCtx(probe map[string]exec.Result) *exec.Context {
	resp := map[string]exec.Result{
		(exec.Command{Argv: []string{"mdadm", "--detail", "/dev/md0"}}).String(): {Code: 1, Stderr: mdadmTestNoArray},
	}
	for _, dev := range []string{"/dev/sda", "/dev/sdb"} {
		resp[(exec.Command{Argv: []string{"mdadm", "--examine", "--export", dev}}).String()] =
			exec.Result{Code: 1, Stderr: strings.Replace(mdadmTestNoSuper, "%s", dev, 1)}
	}
	for dev, r := range probe {
		resp[mdadmWipefsKey(dev)] = r
	}
	return mdadmCtx(resp)
}

func mdadmWipefsKey(dev string) string {
	return (exec.Command{Argv: []string{"wipefs", "--no-act", "--noheadings", "--output", "TYPE,OFFSET", dev}}).String()
}

func mdadmRanCreate(c *exec.Context) bool {
	for _, ran := range c.Runner.(*exec.RecordingRunner).RanCommands() {
		if strings.Contains(ran, "--create") {
			return true
		}
	}
	return false
}

func mdadmCreateArgs(extra ...any) *value.Map {
	m := value.MapOf("device", "/dev/md0", "level", "1", "devices", []any{"/dev/sda", "/dev/sdb"})
	for i := 0; i+1 < len(extra); i += 2 {
		m.Set(extra[i].(string), extra[i+1])
	}
	return m
}

// A member mdadm --examine calls clean but which holds a filesystem, or a
// partition table, is refused -- this is the case 5.310 was about: before
// it, "No md superblock detected" was the whole check and `--run` told
// mdadm not to ask about the ext4 it had found.
func TestMdadmCreateRefusesAMemberHoldingAFilesystem(t *testing.T) {
	for name, out := range map[string]string{"ext4": mdadmTestWipefsExt4, "partition table": mdadmTestWipefsGPT} {
		t.Run(name, func(t *testing.T) {
			c := mdadmGuardCtx(map[string]exec.Result{
				"/dev/sda": {},
				"/dev/sdb": {Stdout: out},
			})
			_, err := mdadmCreateFn(c, mdadmCreateArgs())
			if err == nil {
				t.Fatal("create over a member holding signatures was allowed without force")
			}
			if !strings.Contains(err.Error(), "/dev/sdb") || !strings.Contains(err.Error(), strings.Fields(out)[0]) {
				t.Errorf("the refusal does not say which device or what was found: %v", err)
			}
			if mdadmRanCreate(c) {
				t.Error("mdadm --create ran despite the refusal")
			}
		})
	}
}

// Any probe that does not give a clean answer refuses. Before 5.310 an
// examine error was `continue` -- the guard failed open.
func TestMdadmCreateRefusesWhatItCouldNotProbe(t *testing.T) {
	examineSda := (exec.Command{Argv: []string{"mdadm", "--examine", "--export", "/dev/sda"}}).String()
	cases := map[string]func(c *exec.Context){
		"examine errors": func(c *exec.Context) {
			c.Runner.(*exec.RecordingRunner).Responses[examineSda] =
				exec.Result{Code: 1, Stderr: "mdadm: cannot open /dev/sda: Device or resource busy"}
		},
		"wipefs exits non-zero": func(c *exec.Context) {
			c.Runner.(*exec.RecordingRunner).Responses[mdadmWipefsKey("/dev/sda")] =
				exec.Result{Code: 1, Stderr: "wipefs: error: /dev/sda: probing initialization failed"}
		},
		"wipefs cannot be started": func(c *exec.Context) {
			r := c.Runner.(*exec.RecordingRunner)
			r.Errors = map[string]error{mdadmWipefsKey("/dev/sda"): os.ErrPermission}
		},
		"no wipefs on the node": func(c *exec.Context) {
			c.Lookup = func(name string) string {
				if name == "wipefs" {
					return ""
				}
				return "/usr/sbin/" + name
			}
		},
	}
	for name, breakIt := range cases {
		t.Run(name, func(t *testing.T) {
			c := mdadmGuardCtx(map[string]exec.Result{"/dev/sda": {}, "/dev/sdb": {}})
			breakIt(c)
			_, err := mdadmCreateFn(c, mdadmCreateArgs())
			if err == nil {
				t.Fatal("create went ahead over a member that could not be probed")
			}
			if !strings.Contains(err.Error(), "/dev/sda") || !strings.Contains(err.Error(), "could not be checked") {
				t.Errorf("the refusal does not say what could not be checked: %v", err)
			}
			if mdadmRanCreate(c) {
				t.Error("mdadm --create ran despite the refusal")
			}
		})
	}
}

// Clean members: both probes run for every member and spare, and then
// --create runs with --run.
func TestMdadmCreateRunsOverCleanMembers(t *testing.T) {
	c := mdadmGuardCtx(map[string]exec.Result{"/dev/sda": {}, "/dev/sdb": {}})
	out, err := mdadmCreateFn(c, mdadmCreateArgs())
	if err != nil {
		t.Fatalf("create over clean members: %v", err)
	}
	if changed, _ := out.(*value.Map).GetString("changed"); changed != true {
		t.Errorf("create reported no change: %v", out)
	}
	if cm, _ := out.(*value.Map).GetString("comment"); strings.Contains(cm.(string), "force") {
		t.Errorf("a create with nothing overridden mentions force: %v", cm)
	}
	ran := c.Runner.(*exec.RecordingRunner).RanCommands()
	var probed, created int
	for _, r := range ran {
		if strings.HasPrefix(r, "wipefs ") {
			probed++
		}
		if strings.Contains(r, "--create") {
			created++
			if !strings.Contains(r, "--run") {
				t.Errorf("create ran without --run: %s", r)
			}
		}
	}
	if probed != 2 || created != 1 {
		t.Errorf("ran %d probes and %d creates, want 2 and 1:\n%s", probed, created, strings.Join(ran, "\n"))
	}
}

// With force the create goes ahead over a found signature, and the
// comment names what was overwritten.
func TestMdadmForcedCreateSaysWhatItOverrode(t *testing.T) {
	c := mdadmGuardCtx(map[string]exec.Result{
		"/dev/sda": {},
		"/dev/sdb": {Stdout: mdadmTestWipefsExt4},
	})
	out, err := mdadmCreateFn(c, mdadmCreateArgs("force", true))
	if err != nil {
		t.Fatalf("forced create: %v", err)
	}
	if !mdadmRanCreate(c) {
		t.Fatal("a forced create did not run mdadm --create")
	}
	cm, _ := out.(*value.Map).GetString("comment")
	s, _ := cm.(string)
	if !strings.Contains(s, "force overrode") || !strings.Contains(s, "/dev/sdb") || !strings.Contains(s, "ext4") {
		t.Errorf("the comment does not say what force overrode: %q", s)
	}
	if strings.Contains(s, "/dev/sda holds") {
		t.Errorf("the comment names a clean member as overridden: %q", s)
	}
}
