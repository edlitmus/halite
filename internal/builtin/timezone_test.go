package builtin

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/halostat/halostat/internal/exec"
	"github.com/halostat/halostat/internal/value"
)

// The tzutil listing alternates a localised display name with the
// identifier the tool takes back, and only the identifier is a name a
// state can name. Parsed here from the real output of `tzutil /l` on
// Windows 11, so that the shape is the one the tool actually emits and
// not the one this file imagines.
func TestWindowsZonesReturnsIdentifiersAndNotDisplayNames(t *testing.T) {
	c := newCtx(false)
	c.Runner = &exec.RecordingRunner{
		Responses: map[string]exec.Result{
			"tzutil /l": {Stdout: "" +
				"(UTC-12:00) International Date Line West \r\n" +
				"Dateline Standard Time\r\n" +
				"\r\n" +
				"(UTC-11:00) Coordinated Universal Time-11 \r\n" +
				"UTC-11\r\n" +
				"\r\n" +
				"(UTC-08:00) Pacific Time (US & Canada) \r\n" +
				"Pacific Standard Time\r\n" +
				"\r\n"},
		},
	}

	got, err := windowsZones(c)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"Dateline Standard Time", "UTC-11", "Pacific Standard Time"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("got %v, want %v", got, want)
	}
}

// The zone is recovered from wherever the platform in hand keeps it, and
// the symlink wins: it is what the C library reads, so a stale
// /etc/timezone beside it cannot make this report a zone the node is not
// actually running in.
func TestTheSymlinkOutranksTheFilesBesideIt(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the unix zone files do not exist on Windows")
	}
	dir := t.TempDir()
	restore := redirectZoneFiles(t, dir)
	defer restore()

	writeFile(t, etcTimezonePath, "Europe/Berlin\n")
	writeFile(t, zoneNamePath, "Asia/Tokyo\n")
	if err := os.Symlink(filepath.Join(dir, "zoneinfo", "America/Los_Angeles"), localtimePath); err != nil {
		t.Fatal(err)
	}

	got, err := currentZone(newCtx(false))
	if err != nil {
		t.Fatal(err)
	}
	if got != "America/Los_Angeles" {
		t.Errorf("got %q, want America/Los_Angeles", got)
	}

	// With the link gone, /var/db/zoneinfo is next, because that is the
	// only place FreeBSD records the name.
	if err := os.Remove(localtimePath); err != nil {
		t.Fatal(err)
	}
	if got, _ := currentZone(newCtx(false)); got != "Asia/Tokyo" {
		t.Errorf("without the link, got %q, want Asia/Tokyo", got)
	}
}

// A zone held as a copy stays a copy and a zone held as a link stays a
// link. Turning FreeBSD's copy into a symlink is a change to the node
// nobody asked for, and its own tzsetup would undo it on the next run.
func TestLinkZoneKeepsTheFormTheNodeAlreadyUsed(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks to /etc/localtime are not how Windows holds the zone")
	}
	dir := t.TempDir()
	restore := redirectZoneFiles(t, dir)
	defer restore()
	writeFile(t, filepath.Join(zoneinfoDir, "America/Denver"), "TZif-denver")
	writeFile(t, filepath.Join(zoneinfoDir, "Asia/Tokyo"), "TZif-tokyo")

	// Held as a copy: it is rewritten as a copy, with the zone's bytes.
	writeFile(t, localtimePath, "TZif-tokyo")
	if err := linkZone("America/Denver", runtime.GOOS); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(localtimePath)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		t.Error("a zone held as a copy was replaced with a symlink")
	}
	if b, _ := os.ReadFile(localtimePath); string(b) != "TZif-denver" {
		t.Errorf("the copy holds %q, want the Denver zone data", b)
	}

	// Held as a link: it stays a link, pointing at the new zone.
	if err := os.Remove(localtimePath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(zoneinfoDir, "Asia/Tokyo"), localtimePath); err != nil {
		t.Fatal(err)
	}
	if err := linkZone("America/Denver", runtime.GOOS); err != nil {
		t.Fatal(err)
	}
	target, err := os.Readlink(localtimePath)
	if err != nil {
		t.Fatalf("a zone held as a link was replaced with a copy: %v", err)
	}
	if zoneFromPath(target) != "America/Denver" {
		t.Errorf("the link points at %q, want the Denver zone", target)
	}
}

// /etc/timezone is a cache and is rewritten only where the platform keeps one:
// one invented on FreeBSD is a file nothing on that node reads, and one that
// will be wrong the first time the zone is changed by any other means.
//
// This test used to say the same about /var/db/zoneinfo, and that was the
// defect. See the test below.
func TestLinkZoneRewritesOnlyTheNameCachesThatExist(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the unix zone files do not exist on Windows")
	}
	dir := t.TempDir()
	restore := redirectZoneFiles(t, dir)
	defer restore()
	writeFile(t, filepath.Join(zoneinfoDir, "America/Denver"), "TZif-denver")
	writeFile(t, etcTimezonePath, "Asia/Tokyo\n")

	if err := linkZone("America/Denver", "linux"); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(etcTimezonePath); strings.TrimSpace(string(b)) != "America/Denver" {
		t.Errorf("/etc/timezone holds %q, want America/Denver", b)
	}
	if _, err := os.Stat(zoneNamePath); err == nil {
		t.Error("a /var/db/zoneinfo was created on a Linux node that had none")
	}
}

// **A FreeBSD node that has never run tzsetup gets a /var/db/zoneinfo**, and
// the state converges as a result.
//
// # Why this is the opposite of the test above
//
// The rule used to be one rule for both files: rewrite a name record only where
// the platform already keeps one. That is right for /etc/timezone, which is
// Debian's invention, and it is wrong for /var/db/zoneinfo, which `tzsetup(8)`
// calls the "saved name of the timezone file installed last" and reads back
// with `tzsetup -r`. It is FreeBSD's record of the answer.
//
// And FreeBSD copies the zone file to /etc/localtime instead of linking it, so
// that record is the only place the name survives. Without it `currentZone`
// falls through to the abbreviation the running process is in, and
// `timezone.system` asked for `Etc/UTC` compares `UTC` against `Etc/UTC`,
// finds them different, and installs the zone again -- on every run, for ever.
//
// That is not a hypothetical: the fleet `freebsd` leg's VM has no
// /var/db/zoneinfo, and the conformance case for `timezone.system` failed there
// with exactly that change set. The whole cycle is asserted here rather than
// only the file, because the file existing is not the point -- the point is
// that the zone can be read back.
func TestLinkZoneRecordsTheNameOnFreeBSDThatHasNone(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the unix zone files do not exist on Windows")
	}
	dir := t.TempDir()
	restore := redirectZoneFiles(t, dir)
	defer restore()
	writeFile(t, filepath.Join(zoneinfoDir, "Etc/UTC"), "TZif-etc-utc")
	// A copy and no name record anywhere, which is what a FreeBSD cloud
	// image that never ran tzsetup looks like.
	writeFile(t, localtimePath, "TZif-whatever")

	if err := linkZone("Etc/UTC", "freebsd"); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(zoneNamePath)
	if err != nil {
		t.Fatalf("%s was not written, so this node cannot say which zone it is in: %v",
			zoneNamePath, err)
	}
	if got := strings.TrimSpace(string(b)); got != "Etc/UTC" {
		t.Errorf("%s holds %q, want Etc/UTC", zoneNamePath, got)
	}

	// The half that matters. /etc/localtime is a copy here, so `currentZone`
	// cannot read a link target and the name record is its only source: this
	// is the assertion that `setZone` and `currentZone` name the same zone,
	// which is what the state's convergence rests on.
	if got, err := currentZone(newCtx(false)); err != nil || got != "Etc/UTC" {
		t.Errorf("currentZone = %q (%v) after installing Etc/UTC; the state would "+
			"report a change on every run", got, err)
	}
}

// The tz database is a tree of zone files with several plain-text tables
// and two alternate copies of the whole thing beside them, none of which
// is a name set_zone would take.
func TestZoneinfoNamesReturnsZonesAndNotTheTablesBesideThem(t *testing.T) {
	dir := t.TempDir()
	old := zoneinfoDir
	zoneinfoDir = filepath.Join(dir, "zoneinfo")
	defer func() { zoneinfoDir = old }()

	for _, p := range []string{
		"America/Los_Angeles", "America/Argentina/Ushuaia", "UTC",
		"zone.tab", "zone1970.tab", "iso3166.tab", "tzdata.zi", "leapseconds",
		"posixrules", "localtime", "Factory",
		"posix/America/Los_Angeles", "right/America/Los_Angeles",
	} {
		writeFile(t, filepath.Join(zoneinfoDir, filepath.FromSlash(p)), "TZif")
	}

	got, err := zoneinfoNames()
	if err != nil {
		t.Fatal(err)
	}
	want := "America/Argentina/Ushuaia|America/Los_Angeles|UTC"
	if strings.Join(got, "|") != want {
		t.Errorf("got %v, want %s", got, want)
	}
}

// macOS keeps the tz database behind two links -- /usr/share/zoneinfo to
// /var/db/timezone/zoneinfo to a versioned tree -- and WalkDir does not
// follow a link at its root. This is that layout, built on any unix, so
// the guard runs on every CI leg and not only the one that is a Mac: a
// walk of the path as given finds no zones at all (DIVERGENCE 5.131).
func TestZoneinfoNamesFollowsALinkedRoot(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the unix zone files do not exist on Windows")
	}
	dir := t.TempDir()
	real := filepath.Join(dir, "tz", "2026c.1.0", "zoneinfo")
	writeFile(t, filepath.Join(real, "America", "Los_Angeles"), "TZif")
	writeFile(t, filepath.Join(real, "UTC"), "TZif")
	middle := filepath.Join(dir, "db-zoneinfo")
	if err := os.Symlink(real, middle); err != nil {
		t.Fatal(err)
	}
	old := zoneinfoDir
	zoneinfoDir = filepath.Join(dir, "share-zoneinfo")
	defer func() { zoneinfoDir = old }()
	if err := os.Symlink(middle, zoneinfoDir); err != nil {
		t.Fatal(err)
	}

	got, err := zoneinfoNames()
	if err != nil {
		t.Fatal(err)
	}
	if want := "America/Los_Angeles|UTC"; strings.Join(got, "|") != want {
		t.Errorf("got %v, want %s", got, want)
	}
}

// The state is a state: it reports no change when the node already has
// the zone, changes it when it does not, and reports no change again on
// the run after that.
func TestTimezoneSystemConvergesInOneChange(t *testing.T) {
	r := New()
	c, want, settle := zoneFixture(t)

	res, err := r.States.Call(c, "timezone.system", value.MapOf("name", want))
	if err != nil {
		t.Fatal(err)
	}
	if res.Result == nil || !*res.Result {
		t.Fatalf("setting the zone failed: %s", res.Comment)
	}
	if res.Changes == nil || res.Changes.Len() == 0 {
		t.Error("setting the zone reported no change")
	}
	settle()

	res, err = r.States.Call(c, "timezone.system", value.MapOf("name", want))
	if err != nil {
		t.Fatal(err)
	}
	if res.Result == nil || !*res.Result {
		t.Fatalf("the second run failed: %s", res.Comment)
	}
	if res.Changes != nil && res.Changes.Len() != 0 {
		t.Errorf("the second run reported a change: %v", res.Changes)
	}
}

// A zone the node does not have is refused rather than handed to the
// tool, and refused in test mode too, where the tool would never run to
// say so itself.
func TestTimezoneSystemRefusesAZoneTheNodeDoesNotHave(t *testing.T) {
	r := New()
	c, _, _ := zoneFixture(t)
	c.Test = true

	res, err := r.States.Call(c, "timezone.system", value.MapOf("name", "Mars/Olympus_Mons"))
	if err != nil {
		t.Fatal(err)
	}
	if res.Result == nil || *res.Result {
		t.Fatalf("an unknown zone was accepted: %s", res.Comment)
	}
	if !strings.Contains(res.Comment, "list_zones") {
		t.Errorf("the refusal does not say where the names are: %s", res.Comment)
	}
}

// zoneFixture builds a node whose zone can be read and set without
// touching the machine the test runs on: a scripted tzutil on Windows,
// and a redirected tz database everywhere else. It returns a zone the
// node does not currently have, and a function to run between the change
// and the check that it stuck.
func zoneFixture(t *testing.T) (c *exec.Context, want string, settle func()) {
	t.Helper()
	c = newCtx(false)

	if runtime.GOOS == "windows" {
		zone := "Pacific Standard Time"
		listing := "(UTC-08:00) Pacific Time (US & Canada) \r\n" + zone + "\r\n\r\n"
		runner := &exec.RecordingRunner{
			Responses: map[string]exec.Result{
				"tzutil /g": {Stdout: "UTC"},
				"tzutil /l": {Stdout: listing},
			},
		}
		c.Runner = runner
		return c, zone, func() {
			runner.Responses["tzutil /g"] = exec.Result{Stdout: zone}
		}
	}

	dir := t.TempDir()
	restore := redirectZoneFiles(t, dir)
	t.Cleanup(restore)
	writeFile(t, filepath.Join(zoneinfoDir, "America/Denver"), "TZif-denver")
	writeFile(t, filepath.Join(zoneinfoDir, "UTC"), "TZif-utc")
	if err := os.Symlink(filepath.Join(zoneinfoDir, "UTC"), localtimePath); err != nil {
		t.Fatal(err)
	}
	// So that setZone writes the files rather than reaching for systemd,
	// which is what a container without one gets.
	c.Lookup = func(string) string { return "" }

	if runtime.GOOS == "darwin" {
		// darwin does not take the file-writing path at all: setZone
		// drives `systemsetup` and then waits for /etc/localtime to name
		// the zone. The stand-in does what the real tool was measured to
		// do on the `macos` leg (DIVERGENCE 5.131): exit 0 and re-point
		// the link. Before that was measured this was a settle function
		// the test called by hand, which assumed the same thing and
		// demonstrated nothing about it.
		c.Runner = &darwinZoneRunner{t: t}
	}
	return c, "America/Denver", func() {}
}

// redirectZoneFiles points every path the module reads into a temporary
// tree, and returns the function that puts them back.
func redirectZoneFiles(t *testing.T, dir string) func() {
	t.Helper()
	oldZoneinfo, oldLocaltime := zoneinfoDir, localtimePath
	oldEtc, oldName := etcTimezonePath, zoneNamePath
	zoneinfoDir = filepath.Join(dir, "zoneinfo")
	localtimePath = filepath.Join(dir, "etc", "localtime")
	etcTimezonePath = filepath.Join(dir, "etc", "timezone")
	zoneNamePath = filepath.Join(dir, "var", "db", "zoneinfo")
	for _, d := range []string{zoneinfoDir, filepath.Dir(localtimePath), filepath.Dir(zoneNamePath)} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return func() {
		zoneinfoDir, localtimePath = oldZoneinfo, oldLocaltime
		etcTimezonePath, zoneNamePath = oldEtc, oldName
	}
}

// darwinZoneRunner stands in for `systemsetup -settimezone` by moving the
// redirected /etc/localtime, as the real one does.
type darwinZoneRunner struct{ t *testing.T }

func (r *darwinZoneRunner) Run(_ context.Context, cmd exec.Command) (exec.Result, error) {
	if len(cmd.Argv) == 3 && cmd.Argv[0] == "systemsetup" && cmd.Argv[1] == "-settimezone" {
		_ = os.Remove(localtimePath)
		if err := os.Symlink(filepath.Join(zoneinfoDir, cmd.Argv[2]), localtimePath); err != nil {
			r.t.Fatal(err)
		}
	}
	return exec.Result{}, nil
}

// `systemsetup -listtimezones` as a macOS 15.7.9 runner (build 24G830)
// printed it under sudo on the `macos` leg of fleet.yml: a heading, then
// one zone per line with a leading space, then a trailing newline. The
// head and tail are the captured lines; the full listing was 443 zones in
// 445 words, which is the heading's two words and one per zone.
func TestParseSystemsetupZonesReadsTheCapturedListing(t *testing.T) {
	out := "Time Zones:\n Africa/Abidjan\n Africa/Accra\n Africa/Addis_Ababa\n" +
		" Pacific/Wake\n Pacific/Wallis\n"
	got := parseSystemsetupZones(out)
	want := "Africa/Abidjan|Africa/Accra|Africa/Addis_Ababa|Pacific/Wake|Pacific/Wallis"
	if strings.Join(got, "|") != want {
		t.Errorf("got %v, want %s", got, want)
	}
}

// Without root, `systemsetup` refuses and exits 0 -- measured on macOS
// 26.7 (build 25G229). That refusal is not a list of zones, and taking
// it for one would have left list_zones returning nothing.
func TestDarwinZonesIgnoresTheNonRootRefusal(t *testing.T) {
	c := newCtx(false)
	c.Lookup = func(string) string { return "/usr/sbin/systemsetup" }
	c.Runner = &exec.RecordingRunner{Responses: map[string]exec.Result{
		"systemsetup -listtimezones": {Stdout: "You need administrator access to run this tool... exiting!\n"},
	}}
	if got := darwinZones(c); got != nil {
		t.Errorf("the non-root refusal was read as %v", got)
	}
}
