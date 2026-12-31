package config

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// Each rc.d script prepares its log file as root, in a directory the
// service account may be able to write. A symbolic link planted there was
// followed by `chown`, so root gave the account /etc/passwd or any
// other file it named (findings 27 and 62 of the 2026-12-10 audit). The
// function is run here from each script, with chown and install recorded
// rather than run, so the test needs no root.
func TestEveryRcScriptRefusesALogThatIsALinkAndNeverFollowsOne(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the rc scripts are FreeBSD's and need a POSIX sh")
	}
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh on PATH to run the rc scripts with")
	}
	for _, script := range []string{"halostat_hub", "halostat_api", "halostat_node"} {
		src, err := os.ReadFile(filepath.Join("..", "..", "contrib", "rc.d", script))
		if err != nil {
			t.Fatal(err)
		}
		fn := shellFunction(t, string(src), "halostat_prepare_log")
		run := func(logfile string) (string, error) {
			rec := filepath.Join(t.TempDir(), "calls")
			harness := strings.Join([]string{
				`warn() { printf 'warn: %s\n' "$*" >&2; }`,
				`chown() { printf 'chown %s\n' "$*" >> '` + rec + `'; }`,
				`install() { printf 'install %s\n' "$*" >> '` + rec + `'; }`,
				fn,
				`halostat_prepare_log '` + logfile + `' halostat`,
			}, "\n")
			out, err := exec.Command(sh, "-c", harness).CombinedOutput()
			calls, _ := os.ReadFile(rec)
			return string(calls) + string(out), err
		}

		dir := t.TempDir()
		victim := filepath.Join(dir, "passwd")
		if err := os.WriteFile(victim, []byte("root:x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(dir, "hub.log")
		if err := os.Symlink(victim, link); err != nil {
			t.Fatal(err)
		}
		if got, err := run(link); err == nil || strings.Contains(got, "chown") || strings.Contains(got, "install") {
			t.Errorf("%s: a log that is a link to another file was not refused: %v\n%s", script, err, got)
		}
		sub := filepath.Join(dir, "a-directory")
		if err := os.Mkdir(sub, 0o755); err != nil {
			t.Fatal(err)
		}
		if got, err := run(sub); err == nil || strings.Contains(got, "chown") {
			t.Errorf("%s: a log that is a directory was not refused: %v\n%s", script, err, got)
		}

		plain := filepath.Join(dir, "plain.log")
		if err := os.WriteFile(plain, nil, 0o640); err != nil {
			t.Fatal(err)
		}
		if got, err := run(plain); err != nil || !strings.Contains(got, "chown -h halostat "+plain) {
			t.Errorf("%s: an existing log was not given to the account with chown -h: %v\n%s", script, err, got)
		}
		missing := filepath.Join(dir, "new.log")
		if got, err := run(missing); err != nil || !strings.Contains(got, "install -o halostat -m 0640 /dev/null "+missing) {
			t.Errorf("%s: a missing log was not created for the account: %v\n%s", script, err, got)
		}
	}
}

// shellFunction is the text of one function in an rc script, from its
// name to the closing brace at the start of a line.
func shellFunction(t *testing.T, src, name string) string {
	t.Helper()
	start := strings.Index(src, "\n"+name+"()\n")
	if start < 0 {
		t.Fatalf("no function %s", name)
	}
	end := strings.Index(src[start:], "\n}\n")
	if end < 0 {
		t.Fatalf("function %s does not end", name)
	}
	return src[start+1 : start+end+2]
}
