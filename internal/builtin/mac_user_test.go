package builtin

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/halostat/halostat/internal/exec"
	"github.com/halostat/halostat/internal/value"
)

// A `dscl -plist . -read /Users/<name>` record, captured from a real Mac.
func macUserPlist(name, uid, gid, home, shell, real string) string {
	return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>dsAttrTypeStandard:NFSHomeDirectory</key>
	<array><string>` + home + `</string></array>
	<key>dsAttrTypeStandard:PrimaryGroupID</key>
	<array><string>` + gid + `</string></array>
	<key>dsAttrTypeStandard:RealName</key>
	<array><string>` + real + `</string></array>
	<key>dsAttrTypeStandard:UniqueID</key>
	<array><string>` + uid + `</string></array>
	<key>dsAttrTypeStandard:UserShell</key>
	<array><string>` + shell + `</string></array>
</dict>
</plist>
`
}

func macGroupPlist(gid string, members ...string) string {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
	<key>dsAttrTypeStandard:PrimaryGroupID</key>
	<array><string>` + gid + `</string></array>
`)
	if len(members) > 0 {
		b.WriteString("\t<key>dsAttrTypeStandard:GroupMembership</key>\n\t<array>")
		for _, m := range members {
			b.WriteString("<string>" + m + "</string>")
		}
		b.WriteString("</array>\n")
	}
	b.WriteString("</dict>\n</plist>\n")
	return b.String()
}

// notFound is dscl's answer for a record that is not there.
var dsclNotFound = exec.Result{Code: 56, Stderr: "<dscl_cmd> DS Error: -14136 (eDSRecordNotFound)\n"}

// ranArgv reports whether the recorder saw a command whose argument
// vector exactly matches want. It compares the vectors, not the rendered
// string, so an argument with a space in it is not a quoting question.
func ranArgv(runner *exec.RecordingRunner, want ...string) bool {
	for _, cmd := range runner.Ran {
		if len(cmd.Argv) != len(want) {
			continue
		}
		match := true
		for i := range want {
			if cmd.Argv[i] != want[i] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

func ranPrefix(runner *exec.RecordingRunner, prefix ...string) bool {
	for _, cmd := range runner.Ran {
		if len(cmd.Argv) < len(prefix) {
			continue
		}
		match := true
		for i := range prefix {
			if cmd.Argv[i] != prefix[i] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

func macAccountCtx(t *testing.T, responses map[string]exec.Result) (*exec.Context, *exec.RecordingRunner) {
	t.Helper()
	runner := &exec.RecordingRunner{Responses: responses}
	c := newCtx(false)
	c.Runner = runner
	c.Lookup = func(name string) string {
		switch name {
		case "dscl", "dseditgroup", "createhomedir", "rm":
			return "/usr/bin/" + name
		}
		return ""
	}
	return c, runner
}

func TestDsclReadParsesARecordAndReportsMissing(t *testing.T) {
	c, _ := macAccountCtx(t, map[string]exec.Result{
		"dscl -plist . -read /Users/alice": {Stdout: macUserPlist("alice", "501", "20", "/Users/alice", "/bin/zsh", "Alice Q")},
		"dscl -plist . -read /Users/ghost": dsclNotFound,
	})

	rec, ok, err := dsclRead(c, "/Users/alice")
	if err != nil || !ok {
		t.Fatalf("reading alice: ok=%v err=%v", ok, err)
	}
	if dsFirst(rec, "UniqueID") != "501" || dsFirst(rec, "RealName") != "Alice Q" || dsFirst(rec, "UserShell") != "/bin/zsh" {
		t.Errorf("alice read as %v", rec)
	}

	_, ok, err = dsclRead(c, "/Users/ghost")
	if err != nil {
		t.Fatalf("reading a missing record errored: %v", err)
	}
	if ok {
		t.Error("a missing record reported as present")
	}
}

func TestMacUserInfoShape(t *testing.T) {
	c, _ := macAccountCtx(t, map[string]exec.Result{
		"dscl -plist . -read /Users/alice": {Stdout: macUserPlist("alice", "501", "20", "/Users/alice", "/bin/zsh", "Alice Q")},
	})
	m, err := macUserInfo(c, "alice")
	if err != nil {
		t.Fatal(err)
	}
	for k, want := range map[string]any{
		"name": "alice", "uid": int64(501), "gid": int64(20),
		"home": "/Users/alice", "shell": "/bin/zsh", "fullname": "Alice Q",
	} {
		if v, _ := m.Get(k); v != want {
			t.Errorf("info[%q] = %#v, want %#v", k, v, want)
		}
	}
}

func TestMacGroupInfoShape(t *testing.T) {
	c, _ := macAccountCtx(t, map[string]exec.Result{
		"dscl -plist . -read /Groups/devs": {Stdout: macGroupPlist("700", "alice", "bob")},
	})
	m, err := macGroupInfo(c, "devs")
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := m.Get("gid"); v != int64(700) {
		t.Errorf("gid = %#v", v)
	}
	mem, _ := m.Get("members")
	list, ok := mem.([]any)
	if !ok || len(list) != 2 || list[0] != "alice" || list[1] != "bob" {
		t.Errorf("members = %#v", mem)
	}
}

func TestMacUserPresentCreatesWhenAbsent(t *testing.T) {
	c, runner := macAccountCtx(t, map[string]exec.Result{
		"dscl -plist . -read /Users/newbie": dsclNotFound,
		"dscl . -list /Users UniqueID":      {Stdout: "root 0\nalice 501\n"},
	})
	res, err := macUserPresentState(c, value.MapOf(
		"name", "newbie", "fullname", "New Bie", "shell", "/bin/bash"))
	if err != nil {
		t.Fatal(err)
	}
	if !res.Succeeded() || !res.HasChanges() {
		t.Fatalf("create reported %+v", res)
	}
	for _, want := range [][]string{
		{"dscl", ".", "-create", "/Users/newbie", "RealName", "New Bie"},
		{"dscl", ".", "-create", "/Users/newbie", "UniqueID", "502"},
		{"dscl", ".", "-create", "/Users/newbie", "PrimaryGroupID", "20"},
		{"dscl", ".", "-create", "/Users/newbie", "UserShell", "/bin/bash"},
		{"dscl", ".", "-create", "/Users/newbie", "NFSHomeDirectory", "/Users/newbie"},
	} {
		if !ranArgv(runner, want...) {
			t.Errorf("create did not run %v\nran:\n%s", want, strings.Join(runner.RanCommands(), "\n"))
		}
	}
}

func TestMacUserPresentConvergedAndDiff(t *testing.T) {
	rec := macUserPlist("alice", "501", "20", "/Users/alice", "/bin/zsh", "Alice Q")
	base := map[string]exec.Result{"dscl -plist . -read /Users/alice": {Stdout: rec}}

	// Converged: same shell, no change, no dscl -create.
	c, runner := macAccountCtx(t, base)
	got, err := macUserPresentState(c, value.MapOf("name", "alice", "shell", "/bin/zsh"))
	if err != nil {
		t.Fatal(err)
	}
	if !got.Succeeded() || got.HasChanges() {
		t.Errorf("converged reported %+v", got)
	}
	if ranPrefix(runner, "dscl", ".", "-create") {
		t.Error("converged state still ran a dscl -create")
	}

	// Different shell: one change, one create.
	c, runner = macAccountCtx(t, base)
	got, err = macUserPresentState(c, value.MapOf("name", "alice", "shell", "/bin/bash"))
	if err != nil {
		t.Fatal(err)
	}
	if !got.HasChanges() {
		t.Fatalf("a shell change was not seen: %+v", got)
	}
	if !ranArgv(runner, "dscl", ".", "-create", "/Users/alice", "UserShell", "/bin/bash") {
		t.Errorf("the shell was not written: %v", runner.RanCommands())
	}
}

func TestMacUserPresentTestModeWritesNothing(t *testing.T) {
	c, runner := macAccountCtx(t, map[string]exec.Result{
		"dscl -plist . -read /Users/alice": dsclNotFound,
		"dscl . -list /Users UniqueID":     {Stdout: "root 0\n"},
	})
	c.Test = true
	res, err := macUserPresentState(c, value.MapOf("name", "alice"))
	if err != nil {
		t.Fatal(err)
	}
	if res.Result != nil {
		t.Errorf("test mode returned a decided result: %+v", res)
	}
	if ranPrefix(runner, "dscl", ".", "-create") {
		t.Error("test mode ran a dscl -create")
	}
}

func TestMacUserPresentRefusesAPasswordHash(t *testing.T) {
	c, _ := macAccountCtx(t, map[string]exec.Result{
		"dscl -plist . -read /Users/alice": dsclNotFound,
	})
	res, err := macUserPresentState(c, value.MapOf("name", "alice", "password", "$6$abc$def"))
	if err != nil {
		t.Fatal(err)
	}
	if res.Succeeded() {
		t.Errorf("a password hash was accepted on macOS: %+v", res)
	}
	if !strings.Contains(res.Comment, "mac_shadow.set_password") {
		t.Errorf("the refusal does not point at mac_shadow: %q", res.Comment)
	}
}

// On macOS user.present went to specFrom without checking resolveGID's
// error, so a gid naming no group, or one that is not a number, became 0:
// a new account was made in staff and the state succeeded. DIVERGENCE
// 5.744.
func TestMacUserPresentRefusesAGidItCannotResolve(t *testing.T) {
	for _, gid := range []any{"no-such-group-here-4f2a", 1000.7, []any{int64(1000)}} {
		c, runner := macAccountCtx(t, map[string]exec.Result{
			"dscl -plist . -read /Users/newbie": dsclNotFound,
			"dscl . -list /Users UniqueID":      {Stdout: "root 0\nalice 501\n"},
		})
		res, err := macUserPresentState(c, value.MapOf("name", "newbie", "gid", gid))
		if err != nil {
			t.Fatal(err)
		}
		if res.Succeeded() {
			t.Errorf("gid %#v: user.present succeeded: %+v", gid, res)
		}
		if ran := runner.RanCommands(); len(ran) > 0 {
			t.Errorf("gid %#v: ran commands before refusing:\n%s", gid, strings.Join(ran, "\n"))
		}
	}
}

func TestMacUserAbsentState(t *testing.T) {
	c, _ := macAccountCtx(t, map[string]exec.Result{
		"dscl -plist . -read /Users/ghost": dsclNotFound,
	})
	gone, err := macUserAbsentState(c, value.MapOf("name", "ghost"))
	if err != nil {
		t.Fatal(err)
	}
	if !gone.Succeeded() || gone.HasChanges() {
		t.Errorf("absent on a missing account reported %+v", gone)
	}

	c, runner := macAccountCtx(t, map[string]exec.Result{
		"dscl -plist . -read /Users/alice": {Stdout: macUserPlist("alice", "501", "20", "/Users/alice", "/bin/zsh", "Alice")},
	})
	hit, err := macUserAbsentState(c, value.MapOf("name", "alice"))
	if err != nil {
		t.Fatal(err)
	}
	if !hit.Succeeded() || !hit.HasChanges() {
		t.Fatalf("absent on a present account reported %+v", hit)
	}
	if !ranArgv(runner, "dscl", ".", "-delete", "/Users/alice") {
		t.Errorf("absent did not run the delete: %v", runner.RanCommands())
	}
}

func TestMacGroupPresentAndAbsent(t *testing.T) {
	c, runner := macAccountCtx(t, map[string]exec.Result{
		"dscl -plist . -read /Groups/devs": dsclNotFound,
	})
	res, err := macGroupPresentState(c, value.MapOf("name", "devs", "gid", int64(700)))
	if err != nil {
		t.Fatal(err)
	}
	if !res.HasChanges() {
		t.Fatalf("group create reported %+v", res)
	}
	if !ranArgv(runner, "dseditgroup", "-o", "create", "-i", "700", "devs") {
		t.Errorf("group create ran %v", runner.RanCommands())
	}

	// Existing group, different gid: refused, not renumbered.
	c, _ = macAccountCtx(t, map[string]exec.Result{
		"dscl -plist . -read /Groups/devs": {Stdout: macGroupPlist("700")},
	})
	bad, err := macGroupPresentState(c, value.MapOf("name", "devs", "gid", int64(800)))
	if err != nil {
		t.Fatal(err)
	}
	if bad.Succeeded() {
		t.Errorf("a gid change was accepted: %+v", bad)
	}

	// Absent.
	c, runner = macAccountCtx(t, map[string]exec.Result{
		"dscl -plist . -read /Groups/devs": {Stdout: macGroupPlist("700")},
	})
	rm, err := macGroupAbsentState(c, value.MapOf("name", "devs"))
	if err != nil {
		t.Fatal(err)
	}
	if !rm.HasChanges() || !ranArgv(runner, "dseditgroup", "-o", "delete", "devs") {
		t.Errorf("group absent: %+v / %v", rm, runner.RanCommands())
	}
}

func TestMacUserGroupsReadsOnlyTheRecordHeaders(t *testing.T) {
	c, _ := macAccountCtx(t, map[string]exec.Result{
		"dscl . -search /Groups GroupMembership alice": {Stdout: "_lpadmin\t\tGroupMembership = (\n" +
			"    \"alice\"\n)\nadmin\t\tGroupMembership = (\n    \"_mbsetupuser\",\n    \"alice\"\n)\n"},
	})
	got, err := macUserGroups(c, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(got) != "[_lpadmin admin]" {
		t.Errorf("got %v, want [_lpadmin admin]", got)
	}
}

func TestMacUserSetGroupsConverges(t *testing.T) {
	// alice is in staff and admin; wants dev and staff. The listing is the
	// shape `dscl . -search /Groups GroupMembership <user>` printed on
	// macOS 26.7 (build 25G229), with the account renamed: a header, the
	// members indented, and a closing ")" at column 0. The fixture this
	// replaced had the headers alone, which is why a parser that read ")"
	// as a group passed here (DIVERGENCE 5.138).
	search := exec.Result{Stdout: "staff\t\tGroupMembership = (\n" +
		"    \"_mbsetupuser\",\n" +
		"    \"alice\"\n" +
		")\n" +
		"admin\t\tGroupMembership = (\n" +
		"    \"alice\"\n" +
		")\n"}
	c, runner := macAccountCtx(t, map[string]exec.Result{
		"dscl . -search /Groups GroupMembership alice": search,
	})
	if err := macUserSetGroups(c, "alice", []string{"dev", "staff"}, false); err != nil {
		t.Fatal(err)
	}
	if !ranArgv(runner, "dseditgroup", "-o", "edit", "-a", "alice", "-t", "user", "dev") {
		t.Errorf("dev was not added: %v", runner.RanCommands())
	}
	if !ranArgv(runner, "dseditgroup", "-o", "edit", "-d", "alice", "-t", "user", "admin") {
		t.Errorf("admin was not removed: %v", runner.RanCommands())
	}
	if ranArgv(runner, "dseditgroup", "-o", "edit", "-a", "alice", "-t", "user", "staff") {
		t.Errorf("staff was re-added though alice is already in it: %v", runner.RanCommands())
	}

	// append: never removes.
	c, runner = macAccountCtx(t, map[string]exec.Result{
		"dscl . -search /Groups GroupMembership alice": search,
	})
	if err := macUserSetGroups(c, "alice", []string{"dev"}, true); err != nil {
		t.Fatal(err)
	}
	for _, cmd := range runner.Ran {
		for _, a := range cmd.Argv {
			if a == "-d" {
				t.Errorf("append removed a group: %v", runner.RanCommands())
			}
		}
	}
}

func TestMacSafeHomeGuardsTheDelete(t *testing.T) {
	for _, tc := range []struct {
		home string
		ok   bool
	}{
		{"/Users/alice", true},
		{"/Users/alice/", true},
		{"/private/var/empty", true},
		{"/Users", false},
		{"/", false},
		{"", false},
		{"/etc", false},
		{"/Users/", false},
		// Finding 127, DIVERGENCE 5.931: a prefix is not a place.
		{"/Users/../Library", false},
		{"/var/../etc", false},
		{"/Users/alice/../../etc", false},
		{"/Users/./alice", false},
		{"/Users//alice", false},
	} {
		if got := macSafeHome(tc.home); got != tc.ok {
			t.Errorf("macSafeHome(%q) = %v, want %v", tc.home, got, tc.ok)
		}
	}
}

func TestMacAccountModulesAreRegisteredAndRestricted(t *testing.T) {
	r := New()
	want := map[string]bool{
		"mac_user.add": false, "mac_user.delete": false, "mac_user.info": false,
		"mac_user.list_users": false, "mac_user.chuid": false, "mac_user.chgid": false,
		"mac_user.chshell": false, "mac_user.chhome": false, "mac_user.chfullname": false,
		"mac_user.chgroups": false,
		"mac_group.add":     false, "mac_group.delete": false, "mac_group.info": false,
		"mac_group.list_groups": false, "mac_group.members": false, "mac_group.chgid": false,
		"mac_group.adduser": false, "mac_group.deluser": false,
		"mac_shadow.info": false, "mac_shadow.set_password": false, "mac_shadow.del_password": false,
	}
	for name := range want {
		sig, ok := r.Exec.Signatures().Lookup(name)
		if !ok {
			t.Errorf("%s is not registered", name)
			continue
		}
		want[name] = true
		if len(sig.Platforms) != 1 || sig.Platforms[0] != "darwin" {
			t.Errorf("%s platforms = %v, want [darwin]", name, sig.Platforms)
		}
	}
	for name, seen := range want {
		if !seen {
			t.Errorf("%s missing", name)
		}
	}
}

// The password goes to passwd on standard input, never in an argv,
// where every local account can read it through `ps` (DIVERGENCE 5.134).
// Platform-neutral: this is what the module hands to the runner, so it
// runs on every CI leg and not only on a Mac.
func TestMacShadowSetPasswordKeepsThePasswordOutOfArgv(t *testing.T) {
	const secret = `s3cret with "quotes" and \ backslash`
	c, runner := macShadowCtx(t, macShadowPrompts)

	if err := macShadowSetPassword(c, "halitet1", secret); err != nil {
		t.Fatal(err)
	}
	var cmd exec.Command
	for _, ran := range runner.Ran {
		for _, arg := range ran.Argv {
			if strings.Contains(arg, "s3cret") {
				t.Errorf("the password is in argv: %q", ran.Argv)
			}
		}
		if ran.Argv[0] == "passwd" {
			cmd = ran
		}
	}
	if strings.Join(cmd.Argv, " ") != "passwd halitet1" {
		t.Fatalf("ran %v, want passwd halitet1 among them", runner.RanCommands())
	}
	// Verbatim, twice, for passwd's two prompts: nothing is escaped,
	// because passwd reads a line and does not tokenise it.
	if want := secret + "\n" + secret + "\n"; cmd.Stdin != want {
		t.Errorf("stdin is %q, want %q", cmd.Stdin, want)
	}
	if cmd.Timeout == 0 {
		t.Error("passwd runs with no timeout, so a prompt on a terminal would hang the run")
	}
}

// passwd exits 0 when it refuses, so the module reads its stderr, and
// reads it for what success looks like. Both stderr strings are the ones
// passwd printed on a macOS 15.7.9 runner under sudo.
func TestMacShadowSetPasswordReadsPasswdsStderrNotItsExit(t *testing.T) {
	c, _ := macShadowCtx(t, macShadowPrompts)
	if err := macShadowSetPassword(c, "halitet1", "x"); err != nil {
		t.Errorf("passwd's two prompts alone were taken as a failure: %v", err)
	}

	c, _ = macShadowCtx(t, exec.Result{Stderr: "passwd: Unknown user name 'halitet1'.\n"})
	err := macShadowSetPassword(c, "halitet1", "x")
	if err == nil || !strings.Contains(err.Error(), "Unknown user name") {
		t.Errorf("passwd's refusal with exit 0 was taken as success: %v", err)
	}
}

// An account that is not there is refused before passwd runs.
func TestMacShadowSetPasswordRefusesAnAccountThatIsNotThere(t *testing.T) {
	c, runner := macAccountCtx(t, map[string]exec.Result{
		"dscl -plist . -read /Users/ghost": dsclNotFound,
	})
	c.Lookup = func(name string) string { return "/usr/bin/" + name }
	err := macShadowSetPassword(c, "ghost", "x")
	if err == nil || !strings.Contains(err.Error(), "no account named ghost") {
		t.Errorf("got %v", err)
	}
	if ranPrefix(runner, "passwd") {
		t.Error("passwd ran for an account that is not there")
	}
}

// macShadowPrompts is passwd's stderr on success, as captured.
var macShadowPrompts = exec.Result{Stderr: "New password:Retype new password:"}

func macShadowCtx(t *testing.T, passwd exec.Result) (*exec.Context, *exec.RecordingRunner) {
	t.Helper()
	c, runner := macAccountCtx(t, map[string]exec.Result{
		"dscl -plist . -read /Users/halitet1": {Stdout: macUserPlist("halitet1", "501", "20", "/Users/halitet1", "/bin/zsh", "t")},
	})
	runner.Default = passwd
	c.Lookup = func(name string) string { return "/usr/bin/" + name }
	return c, runner
}

// passwd reads the password as a line, so a line break would end it
// early and the rest would become the retype -- or, on the dscl
// interactive path this replaced, a second command run as root. Refused
// before anything runs, as is a name that is not a plain account name
// (a leading `-` is an option to passwd).
func TestMacShadowSetPasswordRefusesASecondCommand(t *testing.T) {
	for _, tc := range []struct{ name, password string }{
		{"halitet1", "x\ndelete /Users/admin"},
		{"halitet1", "x\rdelete /Users/admin"},
		{"halitet1", "tab\there"},
		{"halitet1 /Users/admin", "x"},
		{"../admin", "x"},
		{"-q", "x"},
	} {
		c, runner := macShadowCtx(t, macShadowPrompts)
		if err := macShadowSetPassword(c, tc.name, tc.password); err == nil {
			t.Errorf("name %q, password %q was accepted", tc.name, tc.password)
		}
		if len(runner.Ran) != 0 {
			t.Errorf("name %q ran %v before refusing", tc.name, runner.RanCommands())
		}
	}
}

// macGidlessGroupPlist is the record `dseditgroup -o create -i 20 <name>`
// left behind after refusing with "GID already exists", read with `dscl
// -plist . -read` on a macOS 15.7.9 runner (build 24G830). There is no
// PrimaryGroupID in it (DIVERGENCE 5.148).
const macGidlessGroupPlist = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>dsAttrTypeNative:record_daemon_version</key>
	<array>
		<string>9054000</string>
	</array>
	<key>dsAttrTypeStandard:AppleMetaNodeLocation</key>
	<array>
		<string>/Local/Default</string>
	</array>
	<key>dsAttrTypeStandard:GeneratedUID</key>
	<array>
		<string>566806F9-289D-497A-A69F-4B21D940FAAE</string>
	</array>
	<key>dsAttrTypeStandard:RecordName</key>
	<array>
		<string>halgidrec2670</string>
	</array>
	<key>dsAttrTypeStandard:RecordType</key>
	<array>
		<string>dsRecTypeStandard:Groups</string>
	</array>
</dict>
</plist>
`

// A gid-less record is not a usable group, and group.present says so
// instead of calling it converged.
func TestMacGroupPresentRefusesAGidlessRecord(t *testing.T) {
	c, runner := macAccountCtx(t, map[string]exec.Result{
		"dscl -plist . -read /Groups/halgidrec2670": {Stdout: macGidlessGroupPlist},
	})
	res, err := macGroupPresentState(c, value.MapOf("name", "halgidrec2670"))
	if err != nil {
		t.Fatal(err)
	}
	if res.Succeeded() || !strings.Contains(res.Comment, "no gid") {
		t.Errorf("a gid-less record was accepted: %+v", res)
	}
	if ranPrefix(runner, "dseditgroup") {
		t.Errorf("refusing ran dseditgroup: %v", runner.RanCommands())
	}
}

// wheel's PrimaryGroupID is 0, which macGroupInfo also reads a missing
// one as; the record is what tells them apart.
func TestMacGroupPresentAcceptsGidZero(t *testing.T) {
	c, _ := macAccountCtx(t, map[string]exec.Result{
		"dscl -plist . -read /Groups/wheel": {Stdout: macGroupPlist("0")},
	})
	res, err := macGroupPresentState(c, value.MapOf("name", "wheel"))
	if err != nil {
		t.Fatal(err)
	}
	if !res.Succeeded() || res.HasChanges() {
		t.Errorf("wheel, gid 0, was not converged: %+v", res)
	}
}

// seqRunner answers a command from a queue per key, so a record can be
// absent before a create and present after it.
type seqRunner struct {
	queue map[string][]exec.Result
	ran   []string
}

func (r *seqRunner) Run(_ context.Context, cmd exec.Command) (exec.Result, error) {
	key := cmd.String()
	r.ran = append(r.ran, key)
	q := r.queue[key]
	if len(q) == 0 {
		return exec.Result{}, nil
	}
	res := q[0]
	if len(q) > 1 {
		r.queue[key] = q[1:]
	}
	return res, nil
}

// A create refused for a taken gid leaves a record behind on macOS; the
// state removes it, because the group did not exist before the call.
func TestMacGroupPresentRemovesTheRecordAFailedCreateLeft(t *testing.T) {
	c, _ := macAccountCtx(t, nil)
	read := "dscl -plist . -read /Groups/halgidrec2670"
	runner := &seqRunner{queue: map[string][]exec.Result{
		read: {dsclNotFound, {Stdout: macGidlessGroupPlist}},
		"dseditgroup -o create -i 20 halgidrec2670": {{Code: 64, Stderr: "GID already exists\n"}},
	}}
	c.Runner = runner
	res, err := macGroupPresentState(c, value.MapOf("name", "halgidrec2670", "gid", int64(20)))
	if err != nil {
		t.Fatal(err)
	}
	if res.Succeeded() || !strings.Contains(res.Comment, "GID already exists") {
		t.Errorf("the refused create was not reported: %+v", res)
	}
	deleted := false
	for _, k := range runner.ran {
		if k == "dseditgroup -o delete halgidrec2670" {
			deleted = true
		}
	}
	if !deleted {
		t.Errorf("the record the failed create left was not removed: %v", runner.ran)
	}
}
