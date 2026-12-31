package builtin

import (
	"runtime"
	"strings"
	"testing"

	"github.com/halostat/halostat/internal/exec"
	"github.com/halostat/halostat/internal/states"
	"github.com/halostat/halostat/internal/value"
)

// atqSampleFixture is built from the printf format string this project
// extracted with `strings -a /usr/bin/atq` on a real FreeBSD 15.1 host
// (package FreeBSD-at-15.1): `%s\t%-16s%c%s\t%ld`, preceded by the
// header string `Date\t\t\t\tOwner\t\tQueue\tJob#`. It was not captured
// from a live run -- this account is refused by `at` on that host, and
// root was not available while this module was written -- so the doc
// comment on atParseQueueList and the live test in live_at_test.go are
// where this is checked against the tool actually running.
const atqSampleFixture = "Date\t\t\t\tOwner\t\tQueue\tJob#\n" +
	"Sat Sep 12 16:05:00 2026\ted              a\t5\n" +
	"Sat Sep 12 17:00:00 2026\troot            b\t12\n"

// atqFixtureForThisPlatform is the same queue -- job 5 for `ed`, job 12
// for `root` -- written the way the running platform's own atq writes
// it.
//
// The tests below feed a fixture to a recording runner and then drive
// the real module code, which reads `runtime.GOOS`. A single fixture
// therefore cannot serve both: handing FreeBSD's layout to a build
// running on Linux makes the parser read the weekday as a job number and
// three otherwise-unrelated tests fail on the platform, not on the code.
// That is what running this suite on a real AlmaLinux node showed.
func atqFixtureForThisPlatform() string {
	if runtime.GOOS == "linux" {
		return "5\tSat Sep 12 16:05:00 2026 a ed\n" +
			"12\tSat Sep 12 17:00:00 2026 b root\n"
	}
	return atqSampleFixture
}

func TestAtqParsesTheJobNumberAsTheLastColumn(t *testing.T) {
	jobs, err := atParseQueueList("freebsd", atqSampleFixture)
	if err != nil {
		t.Fatalf("atParseQueueList: %v", err)
	}
	if len(jobs) != 2 {
		t.Fatalf("parsed %d jobs, want 2: %+v", len(jobs), jobs)
	}
	if jobs[0].Job != 5 {
		t.Errorf("first row's job number = %d, want 5 -- got it from the wrong column", jobs[0].Job)
	}
	if jobs[1].Job != 12 {
		t.Errorf("second row's job number = %d, want 12 -- got it from the wrong column", jobs[1].Job)
	}
}

func TestAtqSkipsTheHeaderRow(t *testing.T) {
	jobs, err := atParseQueueList("freebsd", atqSampleFixture)
	if err != nil {
		t.Fatalf("atParseQueueList: %v", err)
	}
	for _, j := range jobs {
		if strings.Contains(j.Raw, "Job#") {
			t.Errorf("the header row was parsed as a job: %+v", j)
		}
	}
}

func TestAtqToleratesSpacesInsteadOfTabs(t *testing.T) {
	// Not every implementation is guaranteed to use exactly the tab
	// layout captured on this host; the job number is trusted because it
	// is the last whitespace-separated field, whatever separates it from
	// the rest.
	jobs, err := atParseQueueList("freebsd", "Date  Owner  Queue  Job#\nSat Sep 12 16:05:00 2026 ed a 7\n")
	if err != nil {
		t.Fatalf("atParseQueueList: %v", err)
	}
	if len(jobs) != 1 || jobs[0].Job != 7 {
		t.Errorf("jobs = %+v, want one job numbered 7", jobs)
	}
}

func TestAtqTreatsAnEmptyQueueAsNoJobsNotAnError(t *testing.T) {
	jobs, err := atParseQueueList("freebsd", "Date\t\t\t\tOwner\t\tQueue\tJob#\n")
	if err != nil {
		t.Fatalf("an empty queue was reported as an error: %v", err)
	}
	if len(jobs) != 0 {
		t.Errorf("jobs = %+v, want none", jobs)
	}
}

func TestAtqRefusesARowWithNoTrailingNumber(t *testing.T) {
	_, err := atParseQueueList("freebsd", "Date\t\t\t\tOwner\t\tQueue\tJob#\nsomething went wrong here\n")
	if err == nil {
		t.Error("a row with no job number at the end was accepted")
	}
}

// at's confirmation is not one sentence, and the second one is lowercase.
//
// Both fixtures below came off real machines. The RHEL one is why this
// test grew: the parser matched the literal "Job " from Debian's at, so
// on AlmaLinux 8 it read `job 2 at Sun Sep 13 18:30:00 2026` as no
// confirmation at all -- and the module reported a failure for a job it
// had just successfully queued, leaving one behind that the caller was
// told did not exist.
func TestAtParseScheduledJobNumberReadsTheConfirmation(t *testing.T) {
	for _, c := range []struct {
		name string
		text string
		want int64
	}{
		{
			"Debian's at",
			"Job 5 will be executed using /bin/sh\n",
			5,
		},
		{
			// Captured from at-3.1.20-12.el8 on AlmaLinux 8.10, warning
			// line and all: the warning arrives first and must not be
			// mistaken for the confirmation or stop the search.
			"at 3.1.20 on AlmaLinux 8, which is lowercase and warns first",
			"warning: commands will be executed using /bin/sh\njob 2 at Sun Sep 13 18:30:00 2026\n",
			2,
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			job, ok := atParseScheduledJobNumber(c.text)
			if !ok || job != c.want {
				t.Errorf("atParseScheduledJobNumber = %d, %v, want %d, true", job, ok, c.want)
			}
		})
	}

	for _, c := range []struct{ name, text string }{
		{"a permission refusal", "you do not have permission to use this program\n"},
		{"nothing at all", ""},
		{"the warning on its own, with no job queued", "warning: commands will be executed using /bin/sh\n"},
		{"a line that says job but names no number", "job scheduling is disabled\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			if job, ok := atParseScheduledJobNumber(c.text); ok {
				t.Errorf("read as job %d, want no confirmation", job)
			}
		})
	}
}

func TestAtCheckPlatformKnowsOnlyLinuxAndFreeBSD(t *testing.T) {
	for _, goos := range []string{"linux", "freebsd"} {
		if err := atCheckPlatform(goos); err != nil {
			t.Errorf("atCheckPlatform(%q) = %v, want nil", goos, err)
		}
	}
	if err := atCheckPlatform("plan9"); err == nil {
		t.Error("an unknown platform was accepted")
	}
}

func TestAtScheduleArgvPassesTheTimeSpecAsSeparateWords(t *testing.T) {
	got, err := atScheduleArgv("freebsd", "", "now + 5 minutes")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"at", "now", "+", "5", "minutes"}
	if !equalStrings(got, want) {
		t.Errorf("atScheduleArgv = %v, want %v", got, want)
	}
}

func TestAtScheduleArgvAddsTheQueueFlag(t *testing.T) {
	got, err := atScheduleArgv("linux", "b", "teatime")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"at", "-q", "b", "teatime"}
	if !equalStrings(got, want) {
		t.Errorf("atScheduleArgv = %v, want %v", got, want)
	}
}

func TestAtScheduleArgvRefusesAnEmptyTimeSpec(t *testing.T) {
	if _, err := atScheduleArgv("linux", "", "   "); err == nil {
		t.Error("a blank time spec was accepted")
	}
}

func TestAtQueueListArgvIsAtDashLWithAnOptionalQueue(t *testing.T) {
	got, err := atQueueListArgv("freebsd", "")
	if err != nil {
		t.Fatal(err)
	}
	if !equalStrings(got, []string{"at", "-l"}) {
		t.Errorf("atQueueListArgv(no queue) = %v", got)
	}
	got, err = atQueueListArgv("linux", "c")
	if err != nil {
		t.Fatal(err)
	}
	if !equalStrings(got, []string{"at", "-l", "-q", "c"}) {
		t.Errorf("atQueueListArgv(queue c) = %v", got)
	}
}

func TestAtRemoveArgvIsAtrmWithTheJobNumber(t *testing.T) {
	got, err := atRemoveArgv("freebsd", 42)
	if err != nil {
		t.Fatal(err)
	}
	if !equalStrings(got, []string{"atrm", "42"}) {
		t.Errorf("atRemoveArgv = %v", got)
	}
}

func TestAtShowArgvIsAtDashC(t *testing.T) {
	got, err := atShowArgv("linux", 42)
	if err != nil {
		t.Fatal(err)
	}
	if !equalStrings(got, []string{"at", "-c", "42"}) {
		t.Errorf("atShowArgv = %v", got)
	}
}

func TestAtScriptWithIdentifierPutsTheMarkerOnItsOwnFirstLine(t *testing.T) {
	script := atScriptWithIdentifier("backup-job", "/usr/local/bin/backup.sh")
	lines := strings.Split(script, "\n")
	if lines[0] != "#HALOSTAT_AT_IDENTIFIER: backup-job" {
		t.Errorf("first line = %q", lines[0])
	}
	if !strings.Contains(script, "/usr/local/bin/backup.sh") {
		t.Errorf("the command is missing from the script: %q", script)
	}
}

// atTestCtx builds a Context whose commands are scripted and whose
// `Which` never touches the real PATH.
func atTestCtx(responses map[string]exec.Result) *exec.Context {
	return &exec.Context{
		Runner: &exec.RecordingRunner{Responses: responses},
		Lookup: func(name string) string { return "/usr/bin/" + name },
	}
}

// stateSucceeded reads a states.Result the way the state compiler does:
// Result is a *bool because nil means "test mode, this would change
// something", so a plain success is a non-nil pointer to true.
func stateSucceeded(r states.Result) bool {
	return r.Result != nil && *r.Result
}

// atRunsHere skips a test that has to go through the platform-gated
// path, naming what still covers it elsewhere.
//
// `atFindByIdentifier` and the states reach `atCheckPlatform`, which
// knows linux and freebsd and refuses the rest by name. So the three
// tests below cannot run on a macOS or Windows runner, and they failed
// there rather than skipping until this was added.
//
// What is *not* lost by skipping: the argument vectors are a table keyed
// on goos, and the `TestAtScheduleArgv*` tests pass a goos explicitly
// rather than reading the host's, so every row is checked from any
// machine. That is the half a platform-specific mistake hides in. This
// is the same split `quota` makes, for the same reason.
func atRunsHere(t *testing.T) {
	t.Helper()
	if err := atCheckPlatform(runtime.GOOS); err != nil {
		t.Skipf("the identifier path goes through the platform table: %v", err)
	}
}

func TestAtFindByIdentifierMatchesTheMarkerLine(t *testing.T) {
	atRunsHere(t)
	listKey := (exec.Command{Argv: []string{"at", "-l"}}).String()
	showKey := (exec.Command{Argv: []string{"at", "-c", "5"}}).String()
	c := atTestCtx(map[string]exec.Result{
		listKey: {Stdout: atqFixtureForThisPlatform()},
		showKey: {Stdout: "#!/bin/sh\n#HALOSTAT_AT_IDENTIFIER: nightly-backup\ncd /\nbackup.sh\n"},
	})
	job, found, err := atFindByIdentifier(c, "nightly-backup")
	if err != nil {
		t.Fatalf("atFindByIdentifier: %v", err)
	}
	if !found || job != 5 {
		t.Errorf("atFindByIdentifier = %d, %v, want 5, true", job, found)
	}
}

func TestAtFindByIdentifierReportsNotFoundRatherThanError(t *testing.T) {
	atRunsHere(t)
	listKey := (exec.Command{Argv: []string{"at", "-l"}}).String()
	c := atTestCtx(map[string]exec.Result{listKey: {Stdout: atqFixtureForThisPlatform()}})
	_, found, err := atFindByIdentifier(c, "no-such-identifier")
	if err != nil {
		t.Fatalf("atFindByIdentifier: %v", err)
	}
	if found {
		t.Error("an identifier that matches no job's script was reported as found")
	}
}

func TestAtPresentSkipsWhenAlreadyQueued(t *testing.T) {
	atRunsHere(t)
	listKey := (exec.Command{Argv: []string{"at", "-l"}}).String()
	showKey := (exec.Command{Argv: []string{"at", "-c", "5"}}).String()
	c := atTestCtx(map[string]exec.Result{
		listKey: {Stdout: atqFixtureForThisPlatform()},
		showKey: {Stdout: "#HALOSTAT_AT_IDENTIFIER: nightly-backup\nbackup.sh\n"},
	})
	result, err := atPresent(c, value.MapOf("name", "backup.sh", "timespec", "now + 1 hour", "identifier", "nightly-backup"))
	if err != nil {
		t.Fatalf("atPresent: %v", err)
	}
	if !stateSucceeded(result) || result.Changes.Len() != 0 {
		t.Errorf("atPresent on an already-queued job = %+v, want true with no changes", result)
	}
	for _, ran := range c.Runner.(*exec.RecordingRunner).RanCommands() {
		if strings.HasPrefix(ran, "at -q") || ran == "at" || strings.Contains(ran, "now") {
			t.Errorf("atPresent scheduled a new job when one already matched: %q", ran)
		}
	}
}

func TestAtPresentSchedulesANewJobAndReportsItsNumber(t *testing.T) {
	atRunsHere(t)
	listKey := (exec.Command{Argv: []string{"at", "-l"}}).String()
	scheduleArgv, err := atScheduleArgv(runtime.GOOS, "", "now + 1 hour")
	if err != nil {
		t.Fatalf("this build's atScheduleArgv does not know %s: %v", runtime.GOOS, err)
	}
	scheduleKey := (exec.Command{Argv: scheduleArgv}).String()
	c := atTestCtx(map[string]exec.Result{
		listKey:     {Stdout: "Date\t\t\t\tOwner\t\tQueue\tJob#\n"},
		scheduleKey: {Stderr: "Job 9 will be executed using /bin/sh\n"},
	})
	result, err := atPresent(c, value.MapOf("name", "backup.sh", "timespec", "now + 1 hour"))
	if err != nil {
		t.Fatalf("atPresent: %v", err)
	}
	if !stateSucceeded(result) || result.Changes.Len() == 0 {
		t.Errorf("scheduling a new job = %+v, want true with changes recorded", result)
	}
	if !strings.Contains(result.Comment, "9") {
		t.Errorf("the comment does not name the job number it scheduled: %q", result.Comment)
	}
}

func TestAtPresentRejectsAnEmptyTimespec(t *testing.T) {
	c := atTestCtx(nil)
	result, err := atPresent(c, value.MapOf("name", "backup.sh", "timespec", ""))
	if err != nil {
		t.Fatalf("atPresent: %v", err)
	}
	if stateSucceeded(result) {
		t.Error("an empty time spec was accepted as success")
	}
}

func TestAtAbsentRemovesTheMatchingJob(t *testing.T) {
	atRunsHere(t)
	listKey := (exec.Command{Argv: []string{"at", "-l"}}).String()
	showKey := (exec.Command{Argv: []string{"at", "-c", "5"}}).String()
	rmKey := (exec.Command{Argv: []string{"atrm", "5"}}).String()
	c := atTestCtx(map[string]exec.Result{
		listKey: {Stdout: atqFixtureForThisPlatform()},
		showKey: {Stdout: "#HALOSTAT_AT_IDENTIFIER: nightly-backup\nbackup.sh\n"},
		rmKey:   {},
	})
	result, err := atAbsent(c, value.MapOf("name", "backup.sh", "identifier", "nightly-backup"))
	if err != nil {
		t.Fatalf("atAbsent: %v", err)
	}
	if !stateSucceeded(result) || result.Changes.Len() == 0 {
		t.Errorf("removing a matched job = %+v, want true with changes recorded", result)
	}
	found := false
	for _, ran := range c.Runner.(*exec.RecordingRunner).RanCommands() {
		if ran == rmKey {
			found = true
		}
	}
	if !found {
		t.Errorf("atAbsent did not run %q", rmKey)
	}
}

func TestAtAbsentIsTrueWhenNothingMatches(t *testing.T) {
	atRunsHere(t)
	listKey := (exec.Command{Argv: []string{"at", "-l"}}).String()
	c := atTestCtx(map[string]exec.Result{listKey: {Stdout: atqFixtureForThisPlatform()}})
	result, err := atAbsent(c, value.MapOf("name", "no-such-job"))
	if err != nil {
		t.Fatalf("atAbsent: %v", err)
	}
	if !stateSucceeded(result) || result.Changes.Len() != 0 {
		t.Errorf("atAbsent on nothing queued = %+v, want true with no changes", result)
	}
}

func TestAtAtrmSkipsAJobThatIsNotQueued(t *testing.T) {
	atRunsHere(t)
	listKey := (exec.Command{Argv: []string{"at", "-l"}}).String()
	c := atTestCtx(map[string]exec.Result{listKey: {Stdout: atqFixtureForThisPlatform()}})
	out, err := atAtrmFn(c, value.MapOf("job", int64(999)))
	if err != nil {
		t.Fatalf("atAtrmFn: %v", err)
	}
	if changed, _ := out.(*value.Map).GetString("changed"); changed != false {
		t.Errorf("removing a job that is not queued reported a change: %v", out)
	}
	rmKey := (exec.Command{Argv: []string{"atrm", "999"}}).String()
	for _, ran := range c.Runner.(*exec.RecordingRunner).RanCommands() {
		if ran == rmKey {
			t.Error("atrm was run against a job that was never queued")
		}
	}
}

func TestAtAtRejectsAnEmptyCommand(t *testing.T) {
	c := atTestCtx(nil)
	if _, err := atAtFn(c, value.MapOf("timespec", "now")); err == nil {
		t.Error("an empty command was accepted")
	}
}

func TestAtAtInTestModeSchedulesNothing(t *testing.T) {
	atRunsHere(t)
	c := atTestCtx(nil)
	c.Test = true
	out, err := atAtFn(c, value.MapOf("timespec", "now + 1 hour", "cmd", "backup.sh"))
	if err != nil {
		t.Fatalf("atAtFn: %v", err)
	}
	comment, _ := out.(*value.Map).GetString("comment")
	if !strings.Contains(comment.(string), "Nothing was changed: this was a test run.") {
		t.Errorf("a test run's comment does not say it changed nothing: %v", comment)
	}
	if len(c.Runner.(*exec.RecordingRunner).RanCommands()) != 0 {
		t.Errorf("a test run executed commands: %v", c.Runner.(*exec.RecordingRunner).RanCommands())
	}
}

func TestAtRefusesWithoutTheTool(t *testing.T) {
	c := &exec.Context{Runner: &exec.RecordingRunner{}, Lookup: func(string) string { return "" }}
	if _, err := atAtFn(c, value.MapOf("timespec", "now", "cmd", "true")); err == nil || !strings.Contains(err.Error(), "at") {
		t.Errorf("atAtFn without at on the node = %v, want an error naming at", err)
	}
}

func TestAtRefusesOnAPlatformItIsNotDeclaredFor(t *testing.T) {
	if runtime.GOOS == "linux" || runtime.GOOS == "freebsd" {
		t.Skip("this is about the platforms at is not declared for")
	}
	_, err := New().Exec.Call(&exec.Context{}, "at.atq", value.NewMap(0))
	if err == nil || !strings.Contains(err.Error(), "this node is "+runtime.GOOS) {
		t.Errorf("at.atq did not refuse by platform: %v", err)
	}
}

// atqLinuxFixture is what `atq` really printed on AlmaLinux 8.10, with
// three jobs queued by the live test. The format string behind it,
// `%ld\t%s %c %s` from at-3.1.20-12.el8's own binary, is the reverse of
// FreeBSD's: the job number comes first and the owner last.
const atqLinuxFixture = "1\tSun Sep 13 18:24:00 2026 a root\n" +
	"2\tSun Sep 13 18:30:00 2026 a root\n" +
	"3\tSun Sep 13 18:37:00 2026 a root\n"

// The two platforms put the job number at opposite ends of the row.
//
// Reading FreeBSD's rule on Linux parsed the owner as the job number and
// failed every row -- `at.atq`, `at.present` and `at.absent` all go
// through here, so the module was unusable on a platform it claims. The
// FreeBSD fixture above and the Linux one here both came off real
// binaries, which is the only reason the disagreement is visible.
func TestAtqReadsTheJobNumberFromWhicheverEndThePlatformPutsItOn(t *testing.T) {
	linux, err := atParseQueueList("linux", atqLinuxFixture)
	if err != nil {
		t.Fatalf("linux: %v", err)
	}
	if len(linux) != 3 {
		t.Fatalf("linux: got %d jobs, want 3", len(linux))
	}
	for i, want := range []int64{1, 2, 3} {
		if linux[i].Job != want {
			t.Errorf("linux job %d = %d, want %d", i, linux[i].Job, want)
		}
	}

	// The same rows read with FreeBSD's rule take the owner for a job
	// number, which is the defect this pair exists to hold shut.
	if _, err := atParseQueueList("freebsd", atqLinuxFixture); err == nil {
		t.Error("FreeBSD's rule read a Linux queue without complaint; it should have found " +
			"the owner where it expected a number")
	}
	// And the reverse: FreeBSD's rows start with a weekday.
	if _, err := atParseQueueList("linux", atqSampleFixture); err == nil {
		t.Error("Linux's rule read a FreeBSD queue without complaint")
	}
}

// A platform this build has not read an atq on gets an error, not a guess.
func TestAtqRefusesAPlatformItHasNoFormatFor(t *testing.T) {
	for _, goos := range []string{"darwin", "windows", "openbsd"} {
		if _, err := atParseQueueList(goos, atqLinuxFixture); err == nil {
			t.Errorf("%s was given a queue parse this build has never checked there", goos)
		}
	}
}
