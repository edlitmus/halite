//go:build unix

package bridge

import (
	"bufio"
	"context"
	"errors"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// A call whose frame the extension does not read ends at the call's
// deadline. The write was unbounded, so an extension that had stopped
// reading its input held the caller, and its pool slot, for ever (finding
// 100 of the 2026-12-10 audit, DIVERGENCE 5.940). `sleep` never reads,
// and a frame of a mebibyte is larger than any pipe buffer.
func TestACallTheExtensionDoesNotReadEndsAtItsDeadline(t *testing.T) {
	cmd := exec.Command("sleep", "60")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Skipf("no sleep to run: %v", err)
	}
	proc := &Process{
		opts: Options{Path: "sleep", Kind: "module", Timeout: time.Second},
		cmd:  cmd, stdin: stdin, stdout: bufio.NewReader(stdout),
		stderrDone: make(chan struct{}),
	}
	close(proc.stderrDone)
	t.Cleanup(func() { proc.Kill("the test is over") })

	done := make(chan error, 1)
	go func() {
		_, err := proc.Call(context.Background(), "say", strings.Repeat("x", 1<<20), nil, nil)
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, ErrTimeout) {
			t.Errorf("the call ended with %v, want a timeout", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("a call the extension never read was still writing 20s after its 1s deadline")
	}
}
