//go:build unix

package cli

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

const inheritedChildEnv = "HALITE_TEST_INHERITED_FDS_CHILD"

// extraInherited is what the parent hands the child on top of 0-2. Forty
// is the number the daemon(8) measurement in #1303 used.
const extraInherited = 40

// openDescriptors is every number below 1024 that fcntl says is open. The
// test cannot use CloseInheritedDescriptors's own enumeration to check it.
func openDescriptors() []int {
	var open []int
	for fd := 0; fd < 1024; fd++ {
		if _, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); err == nil {
			open = append(open, fd)
		}
	}
	return open
}

func joinInts(values []int) string {
	parts := make([]string, len(values))
	for i, v := range values {
		parts[i] = strconv.Itoa(v)
	}
	return strings.Join(parts, ",")
}

// TestInheritedDescriptorsChild is the child half of
// TestCloseInheritedDescriptorsKeepsOnlyWhatTheProcessOpened. It is a test
// only so that the test binary can be re-executed; run alone it skips.
func TestInheritedDescriptorsChild(t *testing.T) {
	if os.Getenv(inheritedChildEnv) == "" {
		t.Skip("the child half of a test that re-executes this binary")
	}

	// A descriptor this process opened itself, the way every os.Open does:
	// close-on-exec. It must survive.
	own, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer own.Close()

	// An inherited descriptor far above the others, to prove the sweep is
	// not a short loop. F_DUPFD hands back a descriptor without
	// close-on-exec, as daemon(8)'s child receives its own.
	high, err := unix.FcntlInt(os.Stdin.Fd(), unix.F_DUPFD, 500)
	if err != nil {
		t.Fatal(err)
	}

	before := openDescriptors()
	closed := CloseInheritedDescriptors()
	after := openDescriptors()

	// os.Stdout is the pipe the parent reads; t.Log would be buffered
	// behind "PASS".
	fmt.Fprintf(os.Stdout, "RESULT closed=%d own=%d high=%d before=%s after=%s\n",
		closed, own.Fd(), high, joinInts(before), joinInts(after))
}

func TestCloseInheritedDescriptorsKeepsOnlyWhatTheProcessOpened(t *testing.T) {
	var extra []*os.File
	for i := 0; i < extraInherited; i++ {
		f, err := os.Open(os.DevNull)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		extra = append(extra, f)
	}

	cmd := exec.Command(os.Args[0], "-test.run=^TestInheritedDescriptorsChild$", "-test.count=1")
	cmd.Env = append(os.Environ(), inheritedChildEnv+"=1")
	cmd.ExtraFiles = extra
	out, err := cmd.Output()
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			t.Fatalf("child failed: %v\n%s%s", err, out, exit.Stderr)
		}
		t.Fatalf("child failed: %v\n%s", err, out)
	}

	var result string
	for _, line := range strings.Split(string(out), "\n") {
		if strings.HasPrefix(line, "RESULT ") {
			result = line
		}
	}
	if result == "" {
		t.Fatalf("the child printed no result; it probably skipped:\n%s", out)
	}
	fields := map[string]string{}
	for _, field := range strings.Fields(strings.TrimPrefix(result, "RESULT ")) {
		name, value, _ := strings.Cut(field, "=")
		fields[name] = value
	}
	closed, _ := strconv.Atoi(fields["closed"])
	own, _ := strconv.Atoi(fields["own"])

	// The child held the forty, plus the high one it made. Counting what
	// was open before, rather than assuming forty, keeps the assertion
	// honest if the runtime's own startup ever leaves one inheritable.
	wantClosed := extraInherited + 1
	if closed != wantClosed {
		t.Errorf("closed %d descriptors, want %d (the forty inherited and one at 500)\n%s",
			closed, wantClosed, result)
	}

	after := map[string]bool{}
	for _, fd := range strings.Split(fields["after"], ",") {
		after[fd] = true
	}
	for fd := 3; fd < 3+extraInherited; fd++ {
		if after[strconv.Itoa(fd)] {
			t.Errorf("inherited descriptor %d is still open\n%s", fd, result)
		}
	}
	if after[fields["high"]] {
		t.Errorf("the descriptor at %s is still open\n%s", fields["high"], result)
	}
	if !after[strconv.Itoa(own)] {
		t.Errorf("descriptor %d, which the child opened itself with close-on-exec, was closed\n%s", own, result)
	}
	for _, fd := range []string{"0", "1", "2"} {
		if !after[fd] {
			t.Errorf("standard descriptor %s was closed\n%s", fd, result)
		}
	}
}
