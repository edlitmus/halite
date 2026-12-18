//go:build unix

package bridge

import (
	"context"
	"encoding/json"
	"errors"
	"syscall"
	"testing"
	"time"
)

// Killing an extension ends what it started. The kill went to the
// extension alone, though the sandbox gives it a process group for this,
// so a forked child outlived every timeout (finding 101 of the 2026-12-10
// audit, DIVERGENCE 5.941).
func TestKillingAnExtensionEndsTheChildrenItStarted(t *testing.T) {
	proc := startEcho(t, func(o *Options) { o.Sandbox = DefaultSandbox() })
	raw, err := proc.Call(context.Background(), "orphan", nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Pid int `json:"pid"`
	}
	if err := json.Unmarshal(raw, &got); err != nil || got.Pid <= 0 {
		t.Fatalf("the extension did not report its child: %s (%v)", raw, err)
	}
	t.Cleanup(func() { _ = syscall.Kill(got.Pid, syscall.SIGKILL) })
	if err := syscall.Kill(got.Pid, 0); err != nil {
		t.Fatalf("the child was not running before the kill: %v", err)
	}

	proc.Kill("the test kills it")

	deadline := time.Now().Add(10 * time.Second)
	for {
		if err := syscall.Kill(got.Pid, 0); errors.Is(err, syscall.ESRCH) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the extension's child, pid %d, was still running 10s after the extension was killed", got.Pid)
		}
		time.Sleep(50 * time.Millisecond)
	}
}
