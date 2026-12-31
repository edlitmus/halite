package builtin

import (
	"path/filepath"
	"testing"

	"github.com/halostat/halostat/internal/exec"
	"github.com/halostat/halostat/internal/states"
	"github.com/halostat/halostat/internal/value"
)

// useSysrcDir lets `file` name a file in dir for the length of a test.
func useSysrcDir(t *testing.T, dir string) {
	t.Helper()
	old := SysrcFileDirs
	SysrcFileDirs = append(append([]string(nil), old...), filepath.Clean(dir))
	t.Cleanup(func() { SysrcFileDirs = old })
}

// **`file` names an rc.conf or a loader.conf, nothing else** (DIVERGENCE
// 5.851). sysrc reads a file by sourcing it as root: on FreeBSD 15.1 a
// file `nobody` wrote in /tmp ran `/usr/bin/id` as uid 0 when `sysrc.get`
// and `sysrc.show` read it. No function may hand sysrc a file outside the
// rc.conf and loader.conf families, in test mode or out of it; the files
// FreeBSD keeps in that format still reach it.
func TestSysrcFileIsAnRCConfOrALoaderConf(t *testing.T) {
	r := New()
	bad := []string{
		"/tmp/planted",
		"/etc/rc.conf.d/../../tmp/planted",
		"/etc/rc.conf.d/sub/x",
		"/etc/rc.conf.d/",
		"/etc/rc.conf.d/.hidden",
		"//etc/rc.conf",
		"etc/rc.conf",
		"/etc/rc.conf.d",
		"/etc/defaults/rc.conf",
		"/root/.profile",
	}
	for _, file := range bad {
		for _, test := range []bool{false, true} {
			rec := &exec.RecordingRunner{}
			c := newCtx(test)
			c.Runner = rec
			c.Lookup = func(string) string { return "/usr/sbin/sysrc" }
			if _, _, err := sysrcGet(c, "foo", file); err == nil {
				t.Errorf("sysrc.get file=%q was accepted", file)
			}
			// sysrc.show and sysrc.set are registered for FreeBSD only, so
			// their bodies are taken from the registry and called directly.
			for _, call := range []struct {
				fn   string
				args *value.Map
			}{
				{"sysrc.show", value.MapOf("file", file)},
				{"sysrc.set", value.MapOf("name", "foo", "value", "YES", "file", file)},
			} {
				fn, ok := r.Exec.Func(call.fn)
				if !ok {
					t.Fatalf("%s is not registered", call.fn)
				}
				if _, err := fn(c, call.args); err == nil {
					t.Errorf("%s file=%q, test=%v, was accepted", call.fn, file, test)
				}
			}
			for name, state := range map[string]func(*exec.Context, *value.Map) (states.Result, error){
				"sysrc.present": sysrcPresent, "sysrc.absent": sysrcAbsent,
			} {
				res, err := state(c, value.MapOf("name", "foo", "value", "YES", "file", file))
				if err != nil {
					t.Fatal(err)
				}
				if res.Result == nil || *res.Result {
					t.Errorf("%s file=%q, test=%v: %+v", name, file, test, res)
				}
			}
			if len(rec.Ran) != 0 {
				t.Errorf("file=%q, test=%v, reached sysrc: %q", file, test, rec.RanCommands())
			}
		}
	}

	for _, file := range []string{"/etc/rc.conf", "/etc/rc.conf.local", "/boot/loader.conf",
		"/boot/loader.conf.local", "/etc/rc.conf.d/nginx", "/usr/local/etc/rc.conf.d/postgresql",
		"/boot/loader.conf.d/zfs.conf"} {
		rec := &exec.RecordingRunner{}
		c := newCtx(false)
		c.Runner = rec
		_, _, _ = sysrcGet(c, "foo", file)
		if got := rec.RanCommands(); len(got) != 1 || got[0] != "sysrc -f "+file+" -n foo" {
			t.Errorf("sysrc.get file=%q ran %q", file, got)
		}
	}
}
