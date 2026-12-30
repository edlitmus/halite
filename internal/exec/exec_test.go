package exec

import (
	"context"
	"os"
	osexec "os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/signature"
	"github.com/halostat/halostat/internal/value"
)

func TestArgvIsNotParsedByAShell(t *testing.T) {
	// The whole point of defaulting to argv: a value that looks like shell
	// syntax is one argument, not a second command.
	r := &OSRunner{}
	args := []string{"a; touch /tmp/halostat-should-not-exist", "$HOME", "`id`"}
	res, err := r.Run(context.Background(), helperCommand(append([]string{"echo"}, args...)...))
	if err != nil {
		t.Fatal(err)
	}
	// One line per argument, so this distinguishes "one argument with a
	// space in it" from "two arguments" — which is the whole subject.
	got := splitLines(res.Stdout)
	if len(got) != len(args) {
		t.Fatalf("the child saw %d arguments, want %d: %q", len(got), len(args), res.Stdout)
	}
	for i := range args {
		if got[i] != args[i] {
			t.Errorf("argument %d = %q, want %q", i, got[i], args[i])
		}
	}
}

func TestShellIsOptIn(t *testing.T) {
	r := &OSRunner{}
	res, err := r.Run(context.Background(), Command{
		Argv:  []string{"echo one" + shellSeparator + " echo two"},
		Shell: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if lines := splitLines(res.Stdout); len(lines) != 2 {
		t.Errorf("the shell did not run the second command: %q", res.Stdout)
	}
}

// splitLines is the helper's output, one entry per line, with the
// platform's line ending removed.
func splitLines(s string) []string {
	var out []string
	for _, line := range strings.Split(s, "\n") {
		if line = strings.TrimRight(line, "\r"); line != "" {
			out = append(out, line)
		}
	}
	return out
}

// SPEC section 15.2: umask reaches the state file, so it has to reach the
// child. The bug this covers was a silent drop, which produced a file with
// the wrong mode and a state that reported success.
func TestUmaskReachesTheChild(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a umask has no meaning on Windows; TestUmaskSaysSoWhereItHasNoMeaning covers that")
	}
	// Looked up rather than written down. `touch` is /usr/bin/touch on
	// Debian and RHEL and /bin/touch on Alpine, where it is a symlink
	// into a multi-call coreutils binary -- so the hard-coded path made
	// this fail on Alpine with "not found" against a machine that has
	// the tool.
	touch, err := osexec.LookPath("touch")
	if err != nil {
		t.Skipf("this host has no touch: %v", err)
	}
	dir := t.TempDir()
	target := filepath.Join(dir, "created")
	r := &OSRunner{}
	_, err = r.Run(context.Background(), Command{
		Argv:  []string{touch, target},
		Umask: "077",
	})
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("mode = %04o, want 0600; the umask did not reach the child", perm)
	}
}

func TestUmaskStillPassesArgvUnparsed(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a umask has no meaning on Windows; there is no rewrite to survive")
	}
	// The umask rewrite goes through a shell, so the argument vector has
	// to survive it intact.
	r := &OSRunner{}
	res, err := r.Run(context.Background(), Command{
		Argv:  []string{"/bin/echo", "a; echo INJECTED", "$HOME", "it's quoted"},
		Umask: "022",
	})
	if err != nil {
		t.Fatal(err)
	}
	// Exact equality is the assertion: echo prints its arguments and
	// nothing else, so anything the shell added or expanded shows up here.
	want := "a; echo INJECTED $HOME it's quoted\n"
	if res.Stdout != want {
		t.Errorf("stdout = %q, want %q", res.Stdout, want)
	}
}

func TestUmaskAppliesToAShellCommandToo(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a umask has no meaning on Windows")
	}
	dir := t.TempDir()
	r := &OSRunner{}
	_, err := r.Run(context.Background(), Command{
		Argv:  []string{"touch " + filepath.Join(dir, "f")},
		Shell: true,
		Umask: "077",
	})
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(dir, "f"))
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("mode = %04o, want 0600", perm)
	}
}

// A mask that is not a mask is refused on every platform, and the
// refusal names the mask.
//
// The platform check used to come first, so on Windows `umask: abc` and
// `umask: 022` produced the same message and it named neither the mask
// nor what was wrong with it.
func TestUmaskRefusesAnythingButAnOctalMask(t *testing.T) {
	for _, bad := range []string{"0777; rm -rf /", "abc", "099", "  ", "77777"} {
		cmd := Command{Argv: []string{"anything"}, Umask: bad}
		_, err := applyUmask(cmd)
		if err == nil {
			t.Errorf("umask %q should be refused", bad)
			continue
		}
		if !strings.Contains(err.Error(), "octal") {
			t.Errorf("umask %q was refused for the wrong reason: %v", bad, err)
		}
	}
	// An unset umask is not an error, it is simply no umask.
	out, err := applyUmask(Command{Argv: []string{"anything"}})
	if err != nil || out.Shell {
		t.Errorf("an empty umask should be a no-op, got %v %v", out, err)
	}
}

// A valid mask is carried out where a umask means something, and
// refused for that reason where it does not.
func TestAValidMaskIsCarriedOutOrExplained(t *testing.T) {
	_, err := applyUmask(Command{Argv: []string{"anything"}, Umask: "022"})
	if runtime.GOOS != "windows" {
		if err != nil {
			t.Errorf("a valid mask was refused: %v", err)
		}
		return
	}
	if err == nil {
		t.Fatal("a umask was accepted on a platform that has none")
	}
	// Not "not supported yet": there is nothing here for a mask to
	// mask, and the message has to point at the control that exists.
	if strings.Contains(err.Error(), "yet") {
		t.Errorf("the refusal implies an implementation is pending: %v", err)
	}
	if !strings.Contains(err.Error(), "access control list") {
		t.Errorf("the refusal does not say what decides permissions here: %v", err)
	}
}

func TestExitCodeIsAnErrorUnlessIgnored(t *testing.T) {
	r := &OSRunner{}
	cmd := helperCommand("say-and-exit", "out", "problem", "3")

	res, err := r.Run(context.Background(), cmd)
	if err == nil {
		t.Error("a non-zero exit should be an error by default")
	}
	if res.Code != 3 {
		t.Errorf("code = %d", res.Code)
	}
	if !strings.Contains(err.Error(), "problem") {
		t.Errorf("the error should carry stderr: %v", err)
	}

	// `unless` and `onlyif` read the code, so for them it is data.
	cmd.IgnoreExitCode = true
	res, err = r.Run(context.Background(), cmd)
	if err != nil {
		t.Errorf("IgnoreExitCode did not suppress the error: %v", err)
	}
	if res.Code != 3 || strings.TrimSpace(res.Stdout) != "out" {
		t.Errorf("result = %+v", res)
	}
}

func TestMissingProgramIsAnError(t *testing.T) {
	r := &OSRunner{}
	if _, err := r.Run(context.Background(), Command{Argv: []string{"/nonexistent/halostat-test"}}); err == nil {
		t.Error("a missing program should be an error")
	}
	if _, err := r.Run(context.Background(), Command{}); err == nil {
		t.Error("an empty argv should be an error")
	}
}

func TestTimeoutStopsALongCommand(t *testing.T) {
	r := &OSRunner{}
	start := time.Now()
	cmd := helperCommand("sleep", "30s")
	cmd.Timeout = 200 * time.Millisecond
	_, err := r.Run(context.Background(), cmd)
	if err == nil {
		t.Fatal("the timeout did not fire")
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("the timeout took %v to fire", elapsed)
	}
	if !strings.Contains(err.Error(), "timed out") {
		t.Errorf("the error should name the timeout rather than say only 'signal: killed': %v", err)
	}
}

// A child that starts a grandchild and then waits: killing only the
// direct child leaves the grandchild to finish and to hold the output
// pipe open, which is what made the timeout above wait 30 seconds before
// the process-group kill went in.
//
// It covers the Windows job object too, which was not there at all: the
// comment where it should have been said WaitDelay bounded a hung child,
// and WaitDelay bounds the wait rather than the runaway. A `cmd.run`
// that timed out left every process its command had started behind.
func TestTimeoutKillsAForkedChildToo(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "survived")
	r := &OSRunner{}

	start := time.Now()
	cmd := helperCommand("spawn-then-sleep", marker)
	cmd.Timeout = 200 * time.Millisecond
	_, err := r.Run(context.Background(), cmd)
	if err == nil {
		t.Fatal("the timeout did not fire")
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("Wait blocked for %v after the timeout; the grandchild kept the pipe open", elapsed)
	}
	// Past the grandchild's own wait: if it were merely orphaned rather
	// than killed, the marker would exist by now.
	time.Sleep(3 * time.Second)
	if _, err := os.Stat(marker); err == nil {
		t.Error("a grandchild outlived the timeout: the process tree was not killed")
	}
}

// A command that exits 0 while a process it started keeps its output
// pipe open succeeded: that is what `service X restart` does when the
// daemon keeps the caller's stderr. os/exec reports it as ErrWaitDelay
// once waitDelay has passed, and Run took that for a failure, so every
// such restart failed its state and the highstate (issue 1094,
// DIVERGENCE 5.867). A non-zero exit in the same shape is still the
// command's own failure.
func TestACommandWhoseChildHoldsThePipeIsJudgedByItsOwnExit(t *testing.T) {
	r := &OSRunner{}

	start := time.Now()
	res, err := r.Run(context.Background(), helperCommand("spawn-then-exit", "0"))
	if err != nil {
		t.Fatalf("a command that exited 0 failed: %v", err)
	}
	if res.Code != 0 || !strings.Contains(res.Stdout, "started") {
		t.Errorf("code %d, stdout %q: want 0 and the output written before the exit", res.Code, res.Stdout)
	}
	if elapsed := time.Since(start); elapsed > 3*waitDelay {
		t.Errorf("Run waited %v for a pipe the grandchild held; waitDelay is %v", elapsed, waitDelay)
	}

	res, err = r.Run(context.Background(), helperCommand("spawn-then-exit", "3"))
	if err == nil || res.Code != 3 {
		t.Errorf("a command that exited 3 gave code %d and error %v", res.Code, err)
	}
}

func TestStdinAndDir(t *testing.T) {
	dir := t.TempDir()
	r := &OSRunner{}
	cmd := helperCommand("cat-then-pwd")
	cmd.Stdin = "fed in\n"
	cmd.Dir = dir
	res, err := r.Run(context.Background(), cmd)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.Stdout, "fed in") {
		t.Errorf("stdin did not reach the child: %q", res.Stdout)
	}
	// The temp dir may be reached through a symlink, so compare the base.
	if !strings.Contains(res.Stdout, filepath.Base(dir)) {
		t.Errorf("Dir did not take effect: %q", res.Stdout)
	}
}

// SPEC section 25.4: a child gets a clean environment, so that a hub
// credential or a pillar value in halostat's own environment cannot leak
// into an arbitrary command.
func TestChildGetsACleanEnvironment(t *testing.T) {
	t.Setenv("HALOSTAT_TEST_SECRET", "do-not-leak")
	r := &OSRunner{}
	res, err := r.Run(context.Background(), helperCommand("env"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(res.Stdout, "do-not-leak") {
		t.Errorf("halostat's environment leaked into the child:\n%s", res.Stdout)
	}
	for _, want := range []string{"PATH=", "LC_ALL=C", "HALOSTAT=1"} {
		if !strings.Contains(res.Stdout, want) {
			t.Errorf("the clean environment is missing %s:\n%s", want, res.Stdout)
		}
	}
}

func TestExplicitEnvReplacesTheCleanOne(t *testing.T) {
	r := &OSRunner{}
	cmd := helperCommand("env")
	cmd.Env = []string{"ONLY=this"}
	res, err := r.Run(context.Background(), cmd)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(res.Stdout, "HALOSTAT=1") {
		t.Errorf("an explicit Env should replace the default entirely:\n%s", res.Stdout)
	}
	if !strings.Contains(res.Stdout, "ONLY=this") {
		t.Errorf("the explicit Env did not take effect:\n%s", res.Stdout)
	}
}

func TestCleanEnvFallsBackToAnExplicitPath(t *testing.T) {
	t.Setenv("PATH", "")
	found := false
	for _, e := range CleanEnv() {
		if strings.HasPrefix(e, "PATH=") {
			// A directory the platform actually keeps programs in,
			// rather than a unix one: the fallback used to be a
			// colon-separated list of unix paths on every platform,
			// which is not a search path on Windows at all.
			found = strings.Contains(e, wantOnFallbackPath)
		}
	}
	if !found {
		t.Errorf("an empty PATH should fall back to a usable one: %v", CleanEnv())
	}
}

func TestCommandStringQuotesWhatNeedsIt(t *testing.T) {
	cases := []struct {
		cmd  Command
		want string
	}{
		{Command{Argv: []string{"ls", "-la", "/tmp"}}, "ls -la /tmp"},
		{Command{Argv: []string{"echo", "two words"}}, `echo "two words"`},
		{Command{Argv: []string{"echo hi"}, Shell: true}, "echo hi"},
	}
	for _, c := range cases {
		if got := c.cmd.String(); got != c.want {
			t.Errorf("String() = %q, want %q", got, c.want)
		}
	}
}

func TestRunAsRefusesAnUnknownAccount(t *testing.T) {
	r := &OSRunner{}
	cmd := helperCommand("echo")
	cmd.RunAs = "halite-no-such-account"
	_, err := r.Run(context.Background(), cmd)
	if err == nil {
		t.Fatal("an unknown account should be refused rather than silently ignored")
	}
	if !strings.Contains(err.Error(), "halite-no-such-account") {
		t.Errorf("the error should name the account: %v", err)
	}
}

// A background command is refused an unknown account exactly as a
// foreground one is. The account switch sat after the background branch,
// so the foreground half of this failed and the background half returned
// a pid: `bg: true` turned `runas` into a no-op, and the process ran as
// whoever the node runs as -- root, on every node in the estate.
func TestRunAsRefusesAnUnknownAccountInTheBackgroundToo(t *testing.T) {
	r := &OSRunner{}
	for _, bg := range []bool{false, true} {
		cmd := helperCommand("echo")
		cmd.RunAs = "halite-no-such-account"
		cmd.Background = bg
		res, err := r.Run(context.Background(), cmd)
		if err == nil {
			t.Errorf("background=%v: an unknown account was accepted and the command started (stdout %q)", bg, res.Stdout)
			continue
		}
		if !strings.Contains(err.Error(), "halite-no-such-account") {
			t.Errorf("background=%v: the error should name the account: %v", bg, err)
		}
	}
}

// ---- registry ----

func testRegistry(t *testing.T) *Registry {
	t.Helper()
	r := NewRegistry()
	r.Add(
		Module{
			Sig: signature.Signature{Module: "test", Function: "echo", Params: []signature.Param{
				{Name: "text", Type: signature.String, Required: true},
			}},
			Fn: func(c *Context, args *value.Map) (any, error) {
				v, _ := args.Get("text")
				return v, nil
			},
		},
		Module{
			Sig: signature.Signature{Module: "test", Function: "fail"},
			Fn: func(c *Context, args *value.Map) (any, error) {
				return nil, os.ErrPermission
			},
		},
	)
	return r
}

func TestRegistryCallsAndReportsMisses(t *testing.T) {
	r := testRegistry(t)
	ctx := &Context{}

	out, err := r.Call(ctx, "test.echo", value.MapOf("text", "hello"))
	if err != nil || out != "hello" {
		t.Fatalf("call = %#v, %v", out, err)
	}
	if !r.Has("test.echo") || r.Has("test.nope") {
		t.Error("Has disagrees with the registry")
	}

	_, err = r.Call(ctx, "test.nope", value.NewMap(0))
	var unknown *UnknownFunctionError
	if !asUnknown(err, &unknown) {
		t.Fatalf("an unknown function should be an UnknownFunctionError, got %T: %v", err, err)
	}
}

// A typo should suggest the function it is one edit from, because the
// alternative is an operator rereading the module list by hand.
func TestUnknownFunctionSuggestsANearMiss(t *testing.T) {
	r := testRegistry(t)
	_, err := r.Call(&Context{}, "test.eco", value.NewMap(0))
	if err == nil {
		t.Fatal("expected an error")
	}
	if !strings.Contains(err.Error(), "test.echo") {
		t.Errorf("the error should suggest test.echo: %v", err)
	}
}

func TestCallPositionalBindsByParameterOrder(t *testing.T) {
	r := testRegistry(t)
	out, err := r.CallPositional(&Context{}, "test.echo", []any{"positional"}, value.NewMap(0))
	if err != nil {
		t.Fatal(err)
	}
	if out != "positional" {
		t.Errorf("out = %#v", out)
	}

	// More positional arguments than parameters is an error rather than a
	// silent drop.
	if _, err := r.CallPositional(&Context{}, "test.echo", []any{"a", "b", "c"}, value.NewMap(0)); err == nil {
		t.Error("surplus positional arguments should be refused")
	}
}

func TestRequiredArgumentIsEnforced(t *testing.T) {
	r := testRegistry(t)
	_, err := r.Call(&Context{}, "test.echo", value.NewMap(0))
	if err == nil {
		t.Fatal("a missing required argument should be an error")
	}
	if !strings.Contains(err.Error(), "text") {
		t.Errorf("the error should name the parameter: %v", err)
	}
}

func TestNamesAreSorted(t *testing.T) {
	names := testRegistry(t).Names()
	if len(names) != 2 {
		t.Fatalf("names = %v", names)
	}
	if names[0] > names[1] {
		t.Errorf("names should be sorted: %v", names)
	}
}

// ---- the recorder, which every module test depends on ----

func TestRecordingRunner(t *testing.T) {
	r := &RecordingRunner{
		Default:   Result{Stdout: "default"},
		Responses: map[string]Result{"id -u": {Stdout: "0"}},
	}
	c := &Context{Runner: r}

	res, _ := c.RunArgv("id", "-u")
	if strings.TrimSpace(res.Stdout) != "0" {
		t.Errorf("a keyed response did not match: %#v", res)
	}
	res, _ = c.RunArgv("something", "else")
	if res.Stdout != "default" {
		t.Errorf("the default was not used: %#v", res)
	}
	if got := r.RanCommands(); len(got) != 2 || got[0] != "id -u" {
		t.Errorf("RanCommands = %v", got)
	}
}

func TestContextLogging(t *testing.T) {
	var lines []string
	c := &Context{Log: func(level, msg string) { lines = append(lines, level+": "+msg) }}
	c.Logf("warning", "%d problems", 2)
	if len(lines) != 1 || !strings.Contains(lines[0], "2 problems") {
		t.Errorf("lines = %v", lines)
	}
	// A context with no logger must not panic; a module logs freely.
	(&Context{}).Logf("info", "dropped")
}

func asUnknown(err error, target **UnknownFunctionError) bool {
	e, ok := err.(*UnknownFunctionError)
	if ok {
		*target = e
	}
	return ok
}

// The one failure an unconverted Salt state reliably produces: `name` was
// a shell line in Salt and is a program name here, so the exec fails with
// a "no such file" naming the whole line. Without a hint that reads as
// "argument parsing", an operator reads it as "the binary is missing".
func TestAnUnsplitCommandLineExplainsItself(t *testing.T) {
	r := &OSRunner{}
	_, err := r.Run(context.Background(), Command{Argv: []string{"/bin/echo hello world"}})
	if err == nil {
		t.Fatal("expected an error")
	}
	for _, want := range []string{"args", "shell: true", "cmd_default_shell", "15.2"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the error should mention %q:\n%v", want, err)
		}
	}

	// A genuinely missing program with no space gets no hint, or the hint
	// becomes noise on every typo.
	_, err = r.Run(context.Background(), Command{Argv: []string{"/nonexistent/halostat-test"}})
	if err == nil {
		t.Fatal("expected an error")
	}
	if strings.Contains(err.Error(), "cmd_default_shell") {
		t.Errorf("a missing program should not get the migration hint:\n%v", err)
	}

	// Nor does a shell command, where a space is the normal case.
	_, err = r.Run(context.Background(), Command{Argv: []string{"/nonexistent/x y"}, Shell: true})
	if err != nil && strings.Contains(err.Error(), "cmd_default_shell") {
		t.Errorf("a shell command should not get the migration hint:\n%v", err)
	}
}

// TestMigrationHintFiresForAnUnconvertedShellLine covers the failure an
// unconverted Salt state reliably produces, and the hint that was
// written for it and never appeared.
//
// `name: bastille stop troupe` was a shell line in Salt and is a single
// program name here. The hint tested errors.Is(err, os.ErrNotExist),
// and a bare name that is not on PATH gives exec.ErrNotFound instead —
// so the one case it existed for was the one case it missed.
func TestMigrationHintFiresForAnUnconvertedShellLine(t *testing.T) {
	r := &OSRunner{}

	_, err := r.Run(context.Background(), Command{Argv: []string{"bastille stop troupe"}})
	if err == nil {
		t.Fatal("a command named after a whole shell line should fail")
	}
	for _, want := range []string{"contains a space", "args", "shell: true", "cmd_default_shell", "15.2"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the error should mention %q:\n%v", want, err)
		}
	}

	// A path that does not exist takes the other branch and must still
	// be explained.
	_, err = r.Run(context.Background(), Command{Argv: []string{"/nonexistent/dir/some command"}})
	if err == nil || !strings.Contains(err.Error(), "contains a space") {
		t.Errorf("an absolute path with a space should be explained too: %v", err)
	}

	// A program that is simply missing, with no space in its name, is
	// not a migration problem and must not be given migration advice.
	_, err = r.Run(context.Background(), Command{Argv: []string{"halite-no-such-program"}})
	if err == nil {
		t.Fatal("a missing program should fail")
	}
	if strings.Contains(err.Error(), "contains a space") {
		t.Errorf("a plain missing program should not get the hint:\n%v", err)
	}

	// Neither should a shell command, where the whole line is the point.
	_, err = r.Run(context.Background(), Command{Shell: true, Argv: []string{"halite-no-such-program --flag"}})
	if err != nil && strings.Contains(err.Error(), "contains a space") {
		t.Errorf("a shell command should not get the hint:\n%v", err)
	}
}

// TestCommandIsNamedOnceInAFailure. The state's Name line already
// carries the command, and os/exec names it in its own error, so a
// wrapper that adds it again gives the operator three copies.
func TestCommandIsNamedOnceInAFailure(t *testing.T) {
	r := &OSRunner{}
	for _, argv := range [][]string{
		{"halite-no-such-program"},              // exec.Error
		{"/nonexistent/halite-no-such-program"}, // fs.PathError
	} {
		_, err := r.Run(context.Background(), Command{Argv: argv})
		if err == nil {
			t.Fatalf("%v should fail", argv)
		}
		if n := strings.Count(err.Error(), argv[0]); n != 1 {
			t.Errorf("%v is named %d times in:\n%v", argv[0], n, err)
		}
	}
}
