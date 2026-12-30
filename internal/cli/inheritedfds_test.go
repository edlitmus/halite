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

const inheritedChildEnv = "HALOSTAT_TEST_INHERITED_FDS_CHILD"

// extraInherited is what the parent hands the child on top of 0-2. Forty
// is the number the daemon(8) measurement in #1303 used.
const extraInherited = 40

// highInherited is where the child plants one more inherited descriptor,
// to prove the sweep is not a short loop.
const highInherited = 500

// descriptorsBySetting is every number from 3 below 1024 that fcntl says
// is open, split by whether it is close-on-exec. The test cannot use
// CloseInheritedDescriptors's own enumeration to check it.
func descriptorsBySetting() (inheritable, closeOnExec []int) {
	for fd := 3; fd < 1024; fd++ {
		flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
		if err != nil {
			continue
		}
		if flags&unix.FD_CLOEXEC != 0 {
			closeOnExec = append(closeOnExec, fd)
		} else {
			inheritable = append(inheritable, fd)
		}
	}
	return inheritable, closeOnExec
}

func joinInts(values []int) string {
	parts := make([]string, len(values))
	for i, v := range values {
		parts[i] = strconv.Itoa(v)
	}
	return strings.Join(parts, ",")
}

func splitInts(list string) map[int]bool {
	set := map[int]bool{}
	for _, field := range strings.Split(list, ",") {
		if n, err := strconv.Atoi(field); err == nil {
			set[n] = true
		}
	}
	return set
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

	// F_DUPFD hands back a descriptor without close-on-exec, as
	// daemon(8)'s child receives its own.
	high, err := unix.FcntlInt(os.Stdin.Fd(), unix.F_DUPFD, highInherited)
	if err != nil {
		t.Fatal(err)
	}

	inheritable, closeOnExecBefore := descriptorsBySetting()
	closed := CloseInheritedDescriptors()
	inheritableAfter, closeOnExecAfter := descriptorsBySetting()
	_, stdinOpen := unix.FcntlInt(0, unix.F_GETFD, 0)

	// Printed to stdout, which the parent reads; t.Log would come after
	// "PASS" and in a different shape.
	fmt.Fprintf(os.Stdout,
		"RESULT closed=%d own=%d high=%d inheritable=%s inheritable_after=%s cloexec=%s cloexec_after=%s stdin_error=%v\n",
		closed, own.Fd(), high,
		joinInts(inheritable), joinInts(inheritableAfter),
		joinInts(closeOnExecBefore), joinInts(closeOnExecAfter), stdinOpen)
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
	high, _ := strconv.Atoi(fields["high"])
	inheritable := splitInts(fields["inheritable"])
	inheritableAfter := splitInts(fields["inheritable_after"])
	closeOnExec := splitInts(fields["cloexec"])
	closeOnExecAfter := splitInts(fields["cloexec_after"])

	// The child may hold more than the forty and the one it made, because
	// whatever started this test may have left descriptors of its own in
	// the parent, and those pass through exec too. That is the situation
	// the function is for, so the assertions are about the child's own
	// classification of what it held, not about a fixed number.
	for fd := 3; fd < 3+extraInherited; fd++ {
		if !inheritable[fd] {
			t.Fatalf("descriptor %d did not reach the child as inheritable, so the test proves nothing\n%s", fd, result)
		}
	}
	if !inheritable[high] {
		t.Fatalf("the descriptor at %d was not inheritable in the child\n%s", high, result)
	}
	if closed != len(inheritable) {
		t.Errorf("closed %d descriptors, but the child held %d without close-on-exec\n%s",
			closed, len(inheritable), result)
	}
	if len(inheritableAfter) != 0 {
		t.Errorf("inheritable descriptors %v are still open\n%s", inheritableAfter, result)
	}
	if !closeOnExec[own] || !closeOnExecAfter[own] {
		t.Errorf("descriptor %d, which the child opened itself with close-on-exec, did not survive\n%s", own, result)
	}
	for fd := range closeOnExec {
		if !closeOnExecAfter[fd] {
			t.Errorf("close-on-exec descriptor %d was closed\n%s", fd, result)
		}
	}
	if fields["stdin_error"] != "<nil>" {
		t.Errorf("standard input was closed: %s\n%s", fields["stdin_error"], result)
	}
}
