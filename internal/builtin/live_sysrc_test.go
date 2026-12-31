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

// `sysrc`, driven for real against the real `sysrc(8)`.
//
// # Why this exists
//
// The evidence note said this module "reads real rc.conf through the real
// `sysrc` on CI's FreeBSD runner". It did not. Its only test swaps in a
// `RecordingRunner`, so on the FreeBSD runner it ran *beside* a real sysrc
// and never called it — the `c.Which("sysrc")` guard decided whether the
// test ran, and the recorder decided what it saw. A skip guard on the real
// tool reads like a test that uses it. DIVERGENCE 5.142.
//
// # It touches no rc.conf that matters
//
// `sysrc -f <file>` is the tool's own way of working on something other
// than /etc/rc.conf, and the module already exposes it. So this drives the
// real binary against a file in a directory the test owns: root is needed
// only because the module declares it, not because anything here writes
// outside the temporary directory.
func TestLiveSysrcWritesAndReadsBackARealRCConf(t *testing.T) {
	if os.Getenv("HALOSTAT_SYSTEM_LIVE") != "1" {
		t.Skip("set HALOSTAT_SYSTEM_LIVE=1 to drive the real sysrc")
	}
	if runtime.GOOS != "freebsd" {
		t.Skipf("sysrc is FreeBSD's, and this is %s", runtime.GOOS)
	}
	c := newCtx(false)
	c.Runner = &exec.OSRunner{}
	if c.Which("sysrc") == "" {
		t.Skip("this FreeBSD has no sysrc, which is itself worth reading in the log")
	}

	rc := filepath.Join(t.TempDir(), "rc.conf")
	useSysrcDir(t, filepath.Dir(rc))
	if err := os.WriteFile(rc, []byte("# written by a test\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	r := New()

	// Absent to begin with, through the module's own reader.
	//
	// `sysrc.get` documents "an empty string when it is not set", and that
	// is the contract being pinned here. The first version of this test
	// asserted an *error* instead, from an assumption about what a reader
	// does with a missing key, and the FreeBSD leg refused it on the first
	// run it ever did -- which is the whole argument for the leg. A test
	// written from an assumption tests the assumption.
	//
	// Worth knowing rather than fixing: because absence is flattened to
	// the empty string, `sysrc.get` cannot tell `halostat_probe_enable` unset
	// from `halostat_probe_enable=""`, and on FreeBSD the second is a real
	// and meaningful state -- `ifconfig_em0=""` is how an interface is
	// declared with no options. The state functions read `sysrcGet`'s
	// second return value and do tell them apart; only the exec function
	// discards it.
	before, err := r.Exec.Call(c, "sysrc.get",
		value.MapOf("name", "halostat_probe_enable", "file", rc))
	if err != nil {
		t.Fatalf("sysrc.get on a setting that is not there: %v", err)
	}
	if s, _ := before.(string); s != "" {
		t.Errorf("sysrc.get returned %#v for a setting that is not there, and the "+
			"function documents an empty string", before)
	}

	// Set it, and read it back with the real tool rather than with the
	// module — a module that agrees with itself proves nothing.
	if _, err := r.Exec.Call(c, "sysrc.set",
		value.MapOf("name", "halostat_probe_enable", "value", "YES", "file", rc)); err != nil {
		t.Fatalf("sysrc.set: %v", err)
	}
	out, err := c.Run(exec.Command{Argv: []string{"sysrc", "-f", rc, "-n", "halostat_probe_enable"}})
	if err != nil {
		t.Fatalf("reading it back with sysrc: %v", err)
	}
	if got := strings.TrimSpace(out.Stdout); got != "YES" {
		t.Errorf("sysrc reports %q after the module set YES", got)
	}
	// And the file on disk says so, which is the half a tool's own
	// read-back cannot establish.
	body, err := os.ReadFile(rc)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), `halostat_probe_enable="YES"`) {
		t.Errorf("the rc.conf does not carry the setting:\n%s", body)
	}

	// The module's own reader agrees with the tool.
	got, err := r.Exec.Call(c, "sysrc.get", value.MapOf("name", "halostat_probe_enable", "file", rc))
	if err != nil {
		t.Fatalf("sysrc.get after set: %v", err)
	}
	if s, _ := got.(string); strings.TrimSpace(s) != "YES" {
		t.Errorf("sysrc.get returned %#v", got)
	}

	// A dry run changes nothing, which is this module's TestReliable
	// claim measured against the real tool rather than against a
	// recorder.
	dry := newCtx(true)
	dry.Runner = &exec.OSRunner{}
	if _, err := r.Exec.Call(dry, "sysrc.set",
		value.MapOf("name", "halostat_probe_enable", "value", "NO", "file", rc)); err != nil {
		t.Fatalf("sysrc.set under test mode: %v", err)
	}
	after, err := c.Run(exec.Command{Argv: []string{"sysrc", "-f", rc, "-n", "halostat_probe_enable"}})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(after.Stdout); got != "YES" {
		t.Errorf("a dry run changed the setting to %q", got)
	}

	// Remove it through the state, which is where removal lives -- the
	// module has no `remove` execution function, and a test that assumed
	// one would have been testing its own assumption.
	res, err := r.States.Call(c, "sysrc.absent",
		value.MapOf("name", "halostat_probe_enable", "file", rc))
	if err != nil {
		t.Fatalf("sysrc.absent: %v", err)
	}
	if !res.Succeeded() || !res.HasChanges() {
		t.Fatalf("sysrc.absent did not remove it: %+v", res)
	}
	body, err = os.ReadFile(rc)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(body), "halostat_probe_enable") {
		t.Errorf("the setting survived removal:\n%s", body)
	}
}

// **Against the real sysrc, a broken rc.conf is an error, not an unset
// variable** (issue 321, section 5). A scratch file, never /etc/rc.conf:
// one that sets foo_enable and then breaks a quote. FreeBSD only; no root
// needed, since the file is the test's own.
func TestLiveSysrcTellsUnsetFromABrokenFile(t *testing.T) {
	if os.Getenv("HALOSTAT_SYSTEM_LIVE") != "1" {
		t.Skip("set HALOSTAT_SYSTEM_LIVE=1 to run the real sysrc")
	}
	if runtime.GOOS != "freebsd" {
		t.Skipf("sysrc is FreeBSD's, and this is %s", runtime.GOOS)
	}
	c := &exec.Context{Runner: &exec.OSRunner{}}
	dir := t.TempDir()
	good := filepath.Join(dir, "rc.conf")
	useSysrcDir(t, dir)
	if err := os.WriteFile(good, []byte("foo_enable=\"YES\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if v, set, err := sysrcGet(c, "foo_enable", good); err != nil || !set || v != "YES" {
		t.Errorf("foo_enable in a good file: %q set=%v err=%v", v, set, err)
	}
	if _, set, err := sysrcGet(c, "bar_enable", good); err != nil || set {
		t.Errorf("an unset variable: set=%v err=%v", set, err)
	}
	broken := filepath.Join(dir, "broken.conf")
	if err := os.WriteFile(broken, []byte("foo_enable=\"YES\"\nbad=\"unterminated\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, set, err := sysrcGet(c, "foo_enable", broken)
	if err == nil {
		t.Fatalf("a broken file was read as foo_enable unset (set=%v)", set)
	}
	if !strings.Contains(err.Error(), "Syntax error") {
		t.Errorf("the error does not carry sysrc's reason: %v", err)
	}
}

// **A read through the real sysrc writes nothing** (DIVERGENCE 5.850).
//
// Before the fix, `sysrc.get` with a name of `foo=$(id -u)` ran `sysrc -f
// F -n 'foo=$(id -u)'`, and FreeBSD 15.1's sysrc wrote `foo="$(id -u)"`
// into F; `sysrc.absent` did the same before it looked at test mode. This
// drives both against a file the test owns and requires the file to be
// byte-for-byte what it was.
func TestLiveSysrcReadsCannotWrite(t *testing.T) {
	if os.Getenv("HALOSTAT_SYSTEM_LIVE") != "1" {
		t.Skip("set HALOSTAT_SYSTEM_LIVE=1 to run the real sysrc")
	}
	if runtime.GOOS != "freebsd" {
		t.Skipf("sysrc is FreeBSD's, and this is %s", runtime.GOOS)
	}
	c := newCtx(false)
	c.Runner = &exec.OSRunner{}
	if c.Which("sysrc") == "" {
		t.Skip("this FreeBSD has no sysrc")
	}
	rc := filepath.Join(t.TempDir(), "rc.conf")
	useSysrcDir(t, filepath.Dir(rc))
	original := []byte("keep_enable=\"YES\"\n")
	if err := os.WriteFile(rc, original, 0o644); err != nil {
		t.Fatal(err)
	}
	r := New()
	for _, name := range []string{"foo=$(id -u)", "keep_enable=NO", "-a"} {
		if got, err := r.Exec.Call(c, "sysrc.get", value.MapOf("name", name, "file", rc)); err == nil {
			t.Errorf("sysrc.get(%q) was accepted and returned %#v", name, got)
		}
		for _, test := range []bool{true, false} {
			c.Test = test
			res, err := r.States.Call(c, "sysrc.absent", value.MapOf("name", name, "file", rc))
			if err != nil {
				t.Fatal(err)
			}
			if res.Succeeded() {
				t.Errorf("sysrc.absent(%q), test=%v, succeeded: %s", name, test, res.Comment)
			}
		}
		c.Test = false
		if now, err := os.ReadFile(rc); err != nil || string(now) != string(original) {
			t.Fatalf("after %q the file is %q (err %v); it was %q", name, now, err, original)
		}
	}
}

// **A file outside rc.conf's family is never handed to sysrc**
// (DIVERGENCE 5.851).
//
// sysrc reads by sourcing, as root: before the fix, `sysrc.get` and
// `sysrc.show` pointed at a file holding `/usr/bin/touch <marker>` ran it.
// This plants that file somewhere `file` may not name, calls both, and
// requires the marker never to appear.
func TestLiveSysrcFileOutsideRCConfIsNotRun(t *testing.T) {
	if os.Getenv("HALOSTAT_SYSTEM_LIVE") != "1" {
		t.Skip("set HALOSTAT_SYSTEM_LIVE=1 to run the real sysrc")
	}
	if runtime.GOOS != "freebsd" {
		t.Skipf("sysrc is FreeBSD's, and this is %s", runtime.GOOS)
	}
	c := newCtx(false)
	c.Runner = &exec.OSRunner{}
	if c.Which("sysrc") == "" {
		t.Skip("this FreeBSD has no sysrc")
	}
	dir := t.TempDir()
	marker := filepath.Join(dir, "ran")
	planted := filepath.Join(dir, "planted")
	if err := os.WriteFile(planted, []byte("foo=1\n/usr/bin/touch "+marker+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	r := New()
	if got, err := r.Exec.Call(c, "sysrc.get", value.MapOf("name", "foo", "file", planted)); err == nil {
		t.Errorf("sysrc.get read %s and returned %#v", planted, got)
	}
	if got, err := r.Exec.Call(c, "sysrc.show", value.MapOf("file", planted)); err == nil {
		t.Errorf("sysrc.show read %s and returned %#v", planted, got)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatalf("sysrc ran the planted file: %s exists", marker)
	}
}
