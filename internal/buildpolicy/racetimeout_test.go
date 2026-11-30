package buildpolicy

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

// **Every race run passes the Makefile's RACE_TIMEOUT** (DIVERGENCE 5.764).
//
// go test kills a package binary after ten minutes unless told otherwise,
// and cmd/halite-node outgrew that under the detector on macOS: the race
// leg failed with "test timed out after 10m0s" while the same package
// passed in about 520 s on Linux. The fix is one value, and the race suite
// is started from four places -- `make race` (which the Linux leg runs),
// the Windows and macOS legs in ci.yml, and the racecheck image -- so a
// value raised in one of them leaves the others on the default, and the
// leg that outgrows it next fails for a reason somebody has already found.
//
// Each invocation is found by its `-race` flag rather than by name, so a
// fifth one added later is held too. The check is on the text, not on a
// run: it says the flag is there and agrees, not that the value is enough.
func TestEveryRaceRunPassesTheSameTimeout(t *testing.T) {
	read := func(rel ...string) string {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(append([]string{"..", ".."}, rel...)...))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	makefile := read("Makefile")
	pinned := regexp.MustCompile(`(?m)^RACE_TIMEOUT\s*=\s*([0-9]+[hms])\s*$`).FindStringSubmatch(makefile)
	if pinned == nil {
		t.Fatal("the Makefile sets no RACE_TIMEOUT")
	}
	want := pinned[1]

	// A line that runs the suite under the detector: `go test` or the
	// Windows wrapper's `test` followed somewhere by -race, or the image's
	// CMD array. Comments are not runs.
	runs := regexp.MustCompile(`(?m)^[^#\n]*(?:\btest\b[^\n]*-race\b|"-race")[^\n]*$`)
	timeout := regexp.MustCompile(`-timeout(?:\s+|", ")(\$\(RACE_TIMEOUT\)|[0-9]+[hms])(?:[\s"]|$)`)
	for _, file := range []struct {
		name string
		text string
		min  int
	}{
		{"Makefile", makefile, 1},
		{".github/workflows/ci.yml", read(".github", "workflows", "ci.yml"), 2},
		{"contrib/docker/race/Dockerfile", read("contrib", "docker", "race", "Dockerfile"), 1},
	} {
		lines := runs.FindAllString(file.text, -1)
		if len(lines) < file.min {
			t.Errorf("%s: found %d race runs, want at least %d; the pattern no longer finds them",
				file.name, len(lines), file.min)
		}
		for _, line := range lines {
			m := timeout.FindStringSubmatch(line)
			switch {
			case m == nil:
				t.Errorf("%s runs the race suite on go test's default ten minutes:\n\t%s", file.name, line)
			case m[1] != want && m[1] != "$(RACE_TIMEOUT)":
				t.Errorf("%s passes -timeout %s and the Makefile's RACE_TIMEOUT is %s:\n\t%s",
					file.name, m[1], want, line)
			}
		}
	}
}
