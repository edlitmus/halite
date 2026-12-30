package builtin

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/halostat/halostat/internal/atomicfile"
	"github.com/halostat/halostat/internal/exec"
	"github.com/halostat/halostat/internal/signature"
	"github.com/halostat/halostat/internal/states"
	"github.com/halostat/halostat/internal/value"
)

// registerTimezone installs the timezone module of SPEC sections 15.2 and
// 15.5.
//
// The zone is named differently on the two families and this build does
// not pretend otherwise. A unix names it the way the tz database does —
// `America/Los_Angeles` — and Windows names it the way its own registry
// does — `Pacific Standard Time`. Salt carries a translation table of
// several hundred rows between the two; this does not, because the table
// is generated from CLDR data that moves, and one that has gone stale
// sets the wrong zone silently. `timezone.list_zones` returns the names
// the node in hand will actually accept, and a state naming a zone the
// node does not have is refused with that list one command away.
func registerTimezone(r *Registries) {
	r.Exec.Add(
		exec.Module{
			Sig: signature.Signature{
				Module: "timezone", Function: "get_zone",
				Doc:      "Return this node's time zone.",
				TestMode: signature.TestNotApplicable,
				Section:  "15.2",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) {
				return currentZone(c)
			},
		},
		exec.Module{
			Sig: signature.Signature{
				Module: "timezone", Function: "set_zone",
				Doc: "Set this node's time zone.",
				Params: []signature.Param{
					req("timezone", signature.String, "The zone, named as this platform names it."),
				},
				Mutates: true, TestMode: signature.TestReliable,
				Privileges: []string{"root"},
				Section:    "15.2",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) {
				want := states.Str(args, "timezone", "")
				if want == "" {
					return nil, fmt.Errorf("set_zone needs a zone")
				}
				// Before test mode, so that test mode does not promise a
				// change the real run must refuse. DIVERGENCE 5.314.
				if err := checkPlatformZoneName(want); err != nil {
					return nil, err
				}
				if c.Test {
					return want, nil
				}
				if err := setZone(c, want); err != nil {
					return nil, err
				}
				return want, nil
			},
		},
		exec.Module{
			Sig: signature.Signature{
				Module: "timezone", Function: "zone_compare",
				Doc: "Report whether this node's time zone is the one named.",
				Params: []signature.Param{
					req("timezone", signature.String, "The zone to compare against."),
				},
				TestMode: signature.TestNotApplicable,
				Section:  "15.2",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) {
				have, err := currentZone(c)
				if err != nil {
					return nil, err
				}
				return sameZone(have, states.Str(args, "timezone", "")), nil
			},
		},
		exec.Module{
			Sig: signature.Signature{
				Module: "timezone", Function: "list_zones",
				Doc:      "Return the time zone names this node will accept. On macOS as root these are `systemsetup`'s own, which exclude `UTC` and the `backward` aliases the tz tree carries; unprivileged, the tz tree's list is returned instead, which is a superset.",
				TestMode: signature.TestNotApplicable,
				Section:  "15.2",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) {
				return listZones(c)
			},
		},
	)

	r.States.Add(states.Module{
		Sig: signature.Signature{
			Module: "timezone", Function: "system",
			Doc: "Ensure this node's time zone is the one named.",
			Params: []signature.Param{
				nameParam("The zone, named as this platform names it. Defaults to the state ID. On macOS the accepted names are `systemsetup -listtimezones`'s rather than the tz tree's: there is no `UTC` (use `GMT`) and no `backward` alias such as `US/Pacific`."),
			},
			Mutates:    true,
			TestMode:   signature.TestReliable,
			Privileges: []string{"root"},
			Section:    "15.5",
		},
		Fn: timezoneSystem,
	})
}

func timezoneSystem(c *exec.Context, args *value.Map) (states.Result, error) {
	want := states.Str(args, "name", "")
	if want == "" {
		return states.False("This state needs a time zone."), nil
	}
	// The listZones check below would refuse a path too, but only on a
	// node whose tree it could read; this does not depend on that.
	if err := checkPlatformZoneName(want); err != nil {
		return states.False(err.Error()), nil
	}

	have, err := currentZone(c)
	if err != nil {
		return states.False(fmt.Sprintf("This node's time zone could not be read: %v", err)), nil
	}
	if sameZone(have, want) {
		return states.True(fmt.Sprintf("The time zone is already %s.", have)), nil
	}

	// A zone the node does not have is a state that cannot succeed, and
	// saying so in test mode is the point of test mode: the tool itself
	// would only say it on the real run.
	if zones, lerr := listZones(c); lerr == nil && len(zones) > 0 && !knownZone(zones, want) {
		return states.False(fmt.Sprintf(
			"This node has no time zone named %s; timezone.list_zones names the ones it has.", want)), nil
	}

	changes := value.MapOf("timezone", states.Change(have, want))
	if c.Test {
		return states.WouldChange(fmt.Sprintf(
			"The time zone would be set to %s, from %s.", want, have), changes), nil
	}
	if err := setZone(c, want); err != nil {
		return states.False(fmt.Sprintf("The time zone could not be set to %s: %v", want, err)), nil
	}
	return states.Changed(fmt.Sprintf("The time zone was set to %s, from %s.", want, have), changes), nil
}

// sameZone compares two zone names the way the platform that issued them
// does. Windows matches its zone names without regard to case; a tz
// database name is a path on a case-sensitive filesystem and is not.
func sameZone(a, b string) bool {
	if b == "" {
		return false
	}
	if runtime.GOOS == "windows" {
		return strings.EqualFold(a, b)
	}
	return a == b
}

func knownZone(zones []string, want string) bool {
	for _, z := range zones {
		if sameZone(z, want) {
			return true
		}
	}
	return false
}

// These are the files a unix keeps the answer in, as variables so that a
// test can point them at a tree it built.
var (
	zoneinfoDir     = "/usr/share/zoneinfo"
	localtimePath   = "/etc/localtime"
	etcTimezonePath = "/etc/timezone"
	// FreeBSD copies the zone file to /etc/localtime rather than linking
	// it, so the name is only recoverable from here.
	zoneNamePath = "/var/db/zoneinfo"
)

// currentZone returns the zone this node is running in.
func currentZone(c *exec.Context) (string, error) {
	if runtime.GOOS == "windows" {
		return windowsZone(c)
	}
	// The symlink is definitive where there is one: it is what the C
	// library reads, so it cannot disagree with the running zone.
	if target, err := os.Readlink(localtimePath); err == nil {
		if name := zoneFromPath(target); name != "" {
			return name, nil
		}
	}
	// FreeBSD, where /etc/localtime is a copy and this file is the name.
	if b, err := atomicfile.Read(zoneNamePath); err == nil {
		if name := strings.TrimSpace(string(b)); name != "" {
			return name, nil
		}
	}
	// Debian, where this file is written alongside the link.
	if b, err := os.ReadFile(etcTimezonePath); err == nil {
		if name := strings.TrimSpace(string(b)); name != "" {
			return name, nil
		}
	}
	if c.Which("timedatectl") != "" {
		res, err := c.Run(exec.Command{
			Argv:           []string{"timedatectl", "show", "-p", "Timezone", "--value"},
			IgnoreExitCode: true,
		})
		if err == nil && res.Code == 0 {
			if name := strings.TrimSpace(res.Stdout); name != "" {
				return name, nil
			}
		}
	}
	// Nothing named the zone, so report the abbreviation the process is
	// running under. It is not a name set_zone would accept, and a state
	// comparing against it decides it has to act — which is the safe
	// direction to be wrong in.
	name, _ := time.Now().Zone()
	return name, nil
}

func windowsZone(c *exec.Context) (string, error) {
	res, err := c.Run(exec.Command{Argv: []string{"tzutil", "/g"}, IgnoreExitCode: true})
	if err != nil {
		return "", err
	}
	if res.Code != 0 {
		return "", fmt.Errorf("tzutil /g: %s", firstLine(res.Stderr+res.Stdout))
	}
	return strings.TrimSpace(res.Stdout), nil
}

// zoneFromPath recovers a zone name from a path into the tz database.
func zoneFromPath(p string) string {
	p = filepath.ToSlash(p)
	if i := strings.LastIndex(p, "/zoneinfo/"); i >= 0 {
		return p[i+len("/zoneinfo/"):]
	}
	return ""
}

// setZone sets the running zone, and the zone the node will come back up
// in, which on every platform here are the same act.
func setZone(c *exec.Context, want string) error {
	switch runtime.GOOS {
	case "windows":
		res, err := c.Run(exec.Command{Argv: []string{"tzutil", "/s", want}, IgnoreExitCode: true})
		if err != nil {
			return err
		}
		if res.Code != 0 {
			return fmt.Errorf("%s", firstLine(res.Stderr+res.Stdout))
		}
		return nil
	case "darwin":
		return darwinSetZone(c, want)
	}
	// systemd's tool does the link, the /etc/timezone file and the
	// running clock together, and is the only supported way to do it on
	// a systemd node: a link written behind its back is reverted.
	if c.Which("timedatectl") != "" {
		res, err := c.Run(exec.Command{
			Argv:           []string{"timedatectl", "set-timezone", want},
			IgnoreExitCode: true,
		})
		if err != nil {
			return err
		}
		if res.Code == 0 {
			return nil
		}
		// timedatectl fails inside a container with no systemd running,
		// where writing the files directly is both possible and correct.
		if !strings.Contains(res.Stderr, "Failed to connect") &&
			!strings.Contains(res.Stderr, "not been booted") {
			return fmt.Errorf("timedatectl: %s", firstLine(res.Stderr))
		}
	}
	return linkZone(want, runtime.GOOS)
}

// zoneLinkWait bounds how long darwinSetZone waits for /etc/localtime to
// name the zone it asked for.
var zoneLinkWait = 5 * time.Second

// darwinSetZone drives `systemsetup`, and does not take its exit status
// as the answer. Measured on a macOS 15.7.9 runner (DIVERGENCE 5.131):
//
//   - `systemsetup -settimezone` exits 0 **before** the change is on
//     disk. Straight afterwards /etc/localtime did not exist at all, and
//     the new link appeared 34ms later. A node with no /etc/localtime is
//     in UTC, silently, and the next state to read the zone would have
//     read a zone the node is not in. So this waits for the link to name
//     the zone, which is what the next run's reader reads, and fails if
//     it never does.
//   - It reports a refusal on **stdout**, and exits 1. The exit-code
//     error carries stderr, which is empty, so the reason was lost: the
//     refusal of an unknown zone read `exited 1:` and nothing else.
func darwinSetZone(c *exec.Context, want string) error {
	res, err := c.Run(exec.Command{
		Argv:           []string{"systemsetup", "-settimezone", want},
		IgnoreExitCode: true,
	})
	if err != nil {
		return err
	}
	out := strings.TrimSpace(res.Stderr + res.Stdout)
	if res.Code != 0 {
		return fmt.Errorf("systemsetup -settimezone %s exited %d: %s", want, res.Code, firstLine(out))
	}
	// Without root, `systemsetup` says so and exits 0.
	if strings.Contains(out, "administrator access") {
		return fmt.Errorf("systemsetup -settimezone %s: %s", want, firstLine(out))
	}
	deadline := time.Now().Add(zoneLinkWait)
	for {
		if target, err := os.Readlink(localtimePath); err == nil && zoneFromPath(target) == want {
			return nil
		}
		if time.Now().After(deadline) {
			target, _ := os.Readlink(localtimePath)
			return fmt.Errorf("systemsetup -settimezone %s exited 0, and %v later %s points at %q",
				want, zoneLinkWait, localtimePath, target)
		}
		time.Sleep(25 * time.Millisecond)
	}
}

// linkZone points /etc/localtime at the zone file by hand, which is what
// a node without systemd needs, and what a container gets.
// linkZone installs a zone by hand, for the platforms with no tool that does
// it: every unix but macOS, and every Linux without systemd running.
//
// `goos` is a parameter rather than read from `runtime.GOOS` so that both
// branches below are testable on whatever machine the suite runs on. The
// `venvPip` rewrite made the same change for the same reason, after the Windows
// branch of a path helper turned out to be unreachable by any test.
//
// The name is checked here as well as by the callers, and the file it
// names is checked after the join, because this is the function that turns
// a string into a path and writes what it finds there into /etc/localtime
// and the name into /var/db/zoneinfo. Before DIVERGENCE 5.314 it did
// neither: `../secret` copied a 0600 file into /etc/localtime at 0644 on
// FreeBSD and recorded `../secret` as the zone for `tzsetup -r` to read.
func linkZone(want, goos string) error {
	src, err := zoneFile(want)
	if err != nil {
		return err
	}

	// Replace it the way it was already held: FreeBSD ships a copy, and
	// turning that into a symlink is a change to the node nobody asked
	// for and one its own tzsetup would undo.
	wasLink := true
	if fi, err := os.Lstat(localtimePath); err == nil {
		wasLink = fi.Mode()&os.ModeSymlink != 0
	}
	if wasLink {
		if err := replaceSymlink(localtimePath, src); err != nil {
			return err
		}
	} else {
		b, err := os.ReadFile(src)
		if err != nil {
			return err
		}
		if err := writeAtomic(localtimePath, b, 0o644); err != nil {
			return err
		}
	}

	// The name, recorded beside the zone data.
	//
	// # One of these is a cache and the other is the answer
	//
	// This used to write both only where the platform already kept one, on the
	// reasoning that "creating either on a node that has neither would be
	// inventing a file that nothing on it reads". That is true of
	// /etc/timezone, which is Debian's, and it is **not** true of
	// /var/db/zoneinfo on FreeBSD. `tzsetup(8)`'s own manual calls that file
	// the "saved name of the timezone file installed last", and `tzsetup -r`
	// reinstalls the zone by reading it. It is the platform's record of the
	// answer, not a cache of it.
	//
	// And FreeBSD copies the zone file to /etc/localtime rather than linking
	// it, so that record is the *only* place the name survives. A node
	// without one -- which is every cloud image that shipped a UTC
	// /etc/localtime without running tzsetup, including this project's own
	// FreeBSD CI runner -- therefore had no readable zone name at all after
	// this function ran. `currentZone` fell through to the abbreviation the
	// process is running under, "UTC", and `timezone.system` asked for
	// `Etc/UTC` compared the two, found them different, and copied the file
	// again. On every run, for ever. DIVERGENCE 5.157 has the measurement.
	//
	// So on FreeBSD and DragonFly it is written whether or not it is there,
	// which is what tzsetup does; elsewhere both stay caches.
	names := []string{etcTimezonePath}
	if goos == "freebsd" || goos == "dragonfly" {
		if err := writeAtomic(zoneNamePath, []byte(want+"\n"), 0o644); err != nil {
			return fmt.Errorf("the zone was installed and %s could not be written, "+
				"so this node cannot say which zone it is in: %w", zoneNamePath, err)
		}
	} else {
		names = append(names, zoneNamePath)
	}
	for _, path := range names {
		if _, err := os.Stat(path); err != nil {
			continue
		}
		if err := writeAtomic(path, []byte(want+"\n"), 0o644); err != nil {
			return err
		}
	}
	return nil
}

// maxZoneName bounds a zone name. The longest in the tz database is 32
// bytes (`America/Argentina/ComodRivadavia`), and the prefixed trees add
// six; four times that leaves room for a name nobody has invented yet
// without letting a caller hand a path of arbitrary length to the
// filesystem.
const maxZoneName = 128

// checkZoneName holds a unix zone name to the tz database's grammar:
// components of ASCII letters, digits, `_`, `+` and `-`, separated by
// single slashes, none of them empty and none starting with `-`.
//
// That excludes `.` and `..` -- a dot is in no component at all -- and a
// leading slash, so a name cannot leave the tree it is joined to. The tz
// project's own rules for new names are narrower still (no digits, at
// most 14 bytes a component), but the legacy names break them: `Etc/GMT+5`,
// `EST5EDT`, `America/Argentina/ComodRivadavia`. No zone name carries a dot,
// which is also what zoneinfoNames relies on to skip `zone.tab` and its
// neighbours. A leading `-` is refused because every tool a name reaches
// (`timedatectl set-timezone`, `systemsetup -settimezone`) would read it
// as an option.
func checkZoneName(name string) error {
	if name == "" || len(name) > maxZoneName {
		return fmt.Errorf("%q is not a time zone name: it must be 1 to %d bytes", name, maxZoneName)
	}
	for _, comp := range strings.Split(name, "/") {
		if comp == "" {
			return fmt.Errorf("%q is not a time zone name: it has an empty component, or a leading or trailing /", name)
		}
		if comp[0] == '-' {
			return fmt.Errorf("%q is not a time zone name: a component starts with -", name)
		}
		for _, r := range comp {
			switch {
			case r >= 'A' && r <= 'Z', r >= 'a' && r <= 'z', r >= '0' && r <= '9',
				r == '_', r == '+', r == '-':
			default:
				return fmt.Errorf("%q is not a time zone name: %q is not a letter, digit, _, + or -", name, r)
			}
		}
	}
	return nil
}

// checkPlatformZoneName applies checkZoneName where a zone name is a path,
// which is everywhere but Windows: there it is a registry key name with
// spaces in it (`Pacific Standard Time`), it is never joined to a
// directory, and tzutil judges it.
func checkPlatformZoneName(name string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	return checkZoneName(name)
}

// zoneFile is the file in the tz database a zone name names, or an error
// saying why there is none.
//
// The grammar keeps the name inside the tree as written, and this keeps it
// inside the tree as resolved. The tree holds links -- Alpine and recent
// Debian ship the `backward` aliases such as `US/Pacific` as relative
// links to the canonical file, and on macOS the root itself is a link --
// so a link is not refused for being one. It is refused for pointing out
// of the tree, which a correctly formed name can still reach if something
// put such a link there. The returned path is the joined one, not the
// resolved one, because the symlink /etc/localtime gets is what
// zoneFromPath reads the name back from: a link to `.../US/Pacific` says
// `US/Pacific`, and one to its target would say `America/Los_Angeles`.
func zoneFile(want string) (string, error) {
	if err := checkZoneName(want); err != nil {
		return "", err
	}
	src := filepath.Join(zoneinfoDir, filepath.FromSlash(want))
	root, err := filepath.EvalSymlinks(zoneinfoDir)
	if err != nil {
		return "", fmt.Errorf("no time zone named %s under %s: %v", want, zoneinfoDir, err)
	}
	resolved, err := filepath.EvalSymlinks(src)
	if err != nil {
		return "", fmt.Errorf("no time zone named %s under %s", want, zoneinfoDir)
	}
	rel, err := filepath.Rel(root, resolved)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", fmt.Errorf("the time zone %s under %s resolves to %s, which is outside it", want, zoneinfoDir, resolved)
	}
	info, err := os.Stat(resolved)
	if err != nil || !info.Mode().IsRegular() {
		return "", fmt.Errorf("no time zone named %s under %s", want, zoneinfoDir)
	}
	return src, nil
}

// replaceSymlink swaps the link atomically, so that a node interrupted
// mid-change has either the old zone or the new one and never no zone at
// all — /etc/localtime missing is UTC, silently.
func replaceSymlink(path, target string) error {
	tmp := path + ".halostat-tmp"
	_ = os.Remove(tmp)
	if err := os.Symlink(target, tmp); err != nil {
		return err
	}
	if err := atomicfile.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// listZones returns the zone names this node accepts.
func listZones(c *exec.Context) ([]string, error) {
	if runtime.GOOS == "windows" {
		return windowsZones(c)
	}
	if runtime.GOOS == "darwin" {
		if zones := darwinZones(c); len(zones) > 0 {
			return zones, nil
		}
	}
	if zones, err := zoneinfoNames(); err == nil && len(zones) > 0 {
		return zones, nil
	}
	if c.Which("timedatectl") != "" {
		res, err := c.Run(exec.Command{
			Argv:           []string{"timedatectl", "list-timezones", "--no-pager"},
			IgnoreExitCode: true,
		})
		if err == nil && res.Code == 0 {
			return nonEmptyLines(res.Stdout), nil
		}
	}
	return nil, fmt.Errorf("this node has no time zone database under %s", zoneinfoDir)
}

// darwinZones asks `systemsetup` which names it takes, because on a Mac
// that is a different set from the tz tree's. Measured on a macOS 15.7.9
// runner: 445 names, and neither `UTC` -- the zone that runner was in --
// nor any of the `backward` aliases such as `US/Pacific`, all of which
// the tree has and `systemsetup -settimezone` refuses (DIVERGENCE 5.131).
// Offering the tree's list made the state's unknown-zone refusal pass a
// name the tool then rejected.
//
// It needs root, and without it prints a refusal and exits 0; nil sends
// the caller to the tree, which is the best a non-root reader can say
// and is a superset of the right answer.
func darwinZones(c *exec.Context) []string {
	if c.Which("systemsetup") == "" {
		return nil
	}
	res, err := c.Run(exec.Command{Argv: []string{"systemsetup", "-listtimezones"}, IgnoreExitCode: true})
	if err != nil || res.Code != 0 || strings.Contains(res.Stdout+res.Stderr, "administrator access") {
		return nil
	}
	return parseSystemsetupZones(res.Stdout)
}

// parseSystemsetupZones reads `systemsetup -listtimezones`: a heading
// line ending in a colon, then one zone per indented line.
func parseSystemsetupZones(out string) []string {
	var zones []string
	for _, line := range nonEmptyLines(out) {
		if strings.HasSuffix(line, ":") || strings.ContainsAny(line, " \t") {
			continue
		}
		zones = append(zones, line)
	}
	sort.Strings(zones)
	return zones
}

// windowsZones reads tzutil's listing, which alternates a display name
// with the identifier the tool takes back, separated by blank lines. The
// display name is localised and the identifier is not, so only the
// identifiers are returned.
func windowsZones(c *exec.Context) ([]string, error) {
	res, err := c.Run(exec.Command{Argv: []string{"tzutil", "/l"}, IgnoreExitCode: true})
	if err != nil {
		return nil, err
	}
	if res.Code != 0 {
		return nil, fmt.Errorf("tzutil /l: %s", firstLine(res.Stderr+res.Stdout))
	}
	var out []string
	for i, line := range nonEmptyLines(res.Stdout) {
		// The identifier is the second of each pair. A display name is
		// always parenthesised with its offset; an identifier never is.
		if i%2 == 1 && !strings.HasPrefix(line, "(") {
			out = append(out, line)
		}
	}
	return out, nil
}

// zoneinfoNames walks the tz database. The files beside the zones — the
// alternate trees and the plain-text tables — are excluded by name
// rather than by content, because reading several thousand files to
// decide would cost more than the rest of the state put together.
//
// The root is resolved before it is walked, because on macOS it is not a
// directory: /usr/share/zoneinfo is a link to /var/db/timezone/zoneinfo,
// which is itself a link to the versioned tree the OS updates in place.
// WalkDir does not follow a link, the root included, so walking the path
// as given visits one entry, finds no zones, and reports a node with a
// full tz database as having none -- which is what every Mac did, and
// what turned off the unknown-zone refusal in timezone.system there.
func zoneinfoNames() ([]string, error) {
	root, err := filepath.EvalSymlinks(zoneinfoDir)
	if err != nil {
		return nil, err
	}
	skipTop := map[string]bool{"posix": true, "right": true}
	skipFile := map[string]bool{
		"posixrules": true, "localtime": true, "Factory": true,
		"leapseconds": true, "leap-seconds.list": true, "SECURITY": true,
	}
	var out []string
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		name := zoneRelative(root, path)
		if name == "" {
			return nil
		}
		if skipTop[strings.SplitN(name, "/", 2)[0]] {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		// A zone name never carries a dot, and every table beside the
		// zones does: zone.tab, zone1970.tab, iso3166.tab, tzdata.zi.
		if d.IsDir() || skipFile[d.Name()] || strings.Contains(d.Name(), ".") {
			return nil
		}
		out = append(out, name)
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(out)
	return out, nil
}

func zoneRelative(root, path string) string {
	rel, err := filepath.Rel(root, path)
	if err != nil || rel == "." {
		return ""
	}
	return filepath.ToSlash(rel)
}

func nonEmptyLines(s string) []string {
	var out []string
	for _, line := range strings.Split(s, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			out = append(out, line)
		}
	}
	return out
}
