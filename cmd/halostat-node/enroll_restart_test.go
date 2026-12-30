package main

import (
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// **`enroll --wait` goes on waiting while the hub restarts** (issue 999,
// DIVERGENCE 5.814). The node talks to the hub through a forwarder, which
// hangs up on every connection while the hub is "down".
func TestEnrollWaitOutlastsAHubRestart(t *testing.T) {
	l := newEnrollLab(t)
	var down atomic.Bool
	front := forwarder(t, l.hub, &down)
	body, err := os.ReadFile(l.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(l.cfg, []byte(strings.Replace(string(body), l.hub, front, 1)), 0o644); err != nil {
		t.Fatal(err)
	}

	waiting, away := make(chan struct{}), make(chan struct{})
	waitingOut := &watchFor{text: "waiting for an operator to accept", seen: waiting}
	awayOut := &watchFor{text: "the hub is not answering", seen: away}
	cmd := exec.Command(os.Args[0], "enroll", "--config", l.cfg, "--root", l.root, "--wait")
	cmd.Env = append(os.Environ(), reexec+"=1")
	var stderr strings.Builder
	cmd.Stdout, cmd.Stderr = io.MultiWriter(waitingOut, awayOut), &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill() })
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	await := func(seen <-chan struct{}, what string) {
		t.Helper()
		select {
		case <-seen:
		case err := <-exited:
			t.Fatalf("enroll --wait ended before %s: %v\n%s%s", what, err, waitingOut, stderr.String())
		case <-time.After(60 * time.Second):
			t.Fatalf("enroll --wait never reached %s\n%s", what, waitingOut)
		}
	}

	await(waiting, "waiting for the operator")
	down.Store(true)
	await(away, "reporting the outage")
	if _, err := l.auth.Accept(l.nodeID); err != nil {
		t.Fatal(err)
	}
	down.Store(false)

	select {
	case err := <-exited:
		if err != nil {
			t.Fatalf("enroll --wait after the restart: %v\n%s%s", err, waitingOut, stderr.String())
		}
	case <-time.After(60 * time.Second):
		t.Fatalf("enroll --wait did not collect its certificate\n%s", waitingOut)
	}
	l.pairMatches(t, "after the restart")
}

// forwarder passes TCP connections to target, and hangs up on them while
// down is set.
func forwarder(t *testing.T, target string, down *atomic.Bool) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			in, err := ln.Accept()
			if err != nil {
				return
			}
			out, err := net.Dial("tcp", target)
			if down.Load() || err != nil {
				in.Close()
				if err == nil {
					out.Close()
				}
				continue
			}
			go func() { _, _ = io.Copy(out, in); out.Close() }()
			go func() { _, _ = io.Copy(in, out); in.Close() }()
		}
	}()
	return ln.Addr().String()
}
