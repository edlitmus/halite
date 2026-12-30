//go:build unix

package main

import (
	"bytes"
	"errors"
	"io"
	"net"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/transport"
)

// The line that tells the operator stopping the command is safe must not
// be written before the command listens for the stop. It was: an interrupt
// between the two killed the command by the signal, with no "still
// running" and no exit 3. TestAnInterruptedOrchRunLeavesTheRunRunning saw
// it once under `make check` and never in 130 runs under CPU load, because
// the window is the few instructions after one write returns.
//
// So the window is held open on purpose. Stderr is a pipe already full,
// and the command blocks inside the write of that line; the interrupt
// arrives then. The test listens for SIGINT itself, so an interrupt
// nobody else hears does not end the test binary.
func TestAnInterruptDuringTheStartedLineIsHeard(t *testing.T) {
	refused := unusedAddress(t)
	client := &transport.Client{HubURL: "https://" + refused, ServerName: "127.0.0.1", Timeout: time.Second}

	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	fillPipe(t, writer)
	realStderr := os.Stderr
	os.Stderr = writer
	t.Cleanup(func() { os.Stderr = realStderr })

	heard := make(chan os.Signal, 1)
	signal.Notify(heard, os.Interrupt)
	t.Cleanup(func() { signal.Stop(heard) })

	exit := make(chan int, 1)
	go func() {
		_, code := waitForStartedRun(client, "call", "20261227T000000000000")
		exit <- code
	}()
	waitUntilBlockedWritingStderr(t)

	if err := syscall.Kill(os.Getpid(), syscall.SIGINT); err != nil {
		t.Fatal(err)
	}
	<-heard
	var said bytes.Buffer
	copied := make(chan struct{})
	go func() { _, _ = io.Copy(&said, reader); close(copied) }()

	select {
	case code := <-exit:
		if code != exitOutcomeUnseen {
			t.Errorf("interrupted while saying the run had started, the wait exited %d, want %d", code, exitOutcomeUnseen)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("an interrupt that arrived while the command said stopping it was safe was never heard: the wait went on")
	}
	_ = writer.Close()
	<-copied
	if !strings.Contains(said.String(), "stopped waiting") {
		t.Errorf("the interrupted wait did not say it had stopped waiting:\n%s", said.String())
	}
}

func unusedAddress(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

// fillPipe writes until the pipe would block, so the next write does.
func fillPipe(t *testing.T, w *os.File) {
	t.Helper()
	raw, err := w.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	chunk := make([]byte, 4096)
	var writeErr error
	if err := raw.Write(func(fd uintptr) bool {
		for {
			if _, err := syscall.Write(int(fd), chunk); err != nil {
				if !errors.Is(err, syscall.EAGAIN) {
					writeErr = err
				}
				return true
			}
		}
	}); err != nil {
		t.Fatal(err)
	}
	if writeErr != nil {
		t.Fatal(writeErr)
	}
}

// waitUntilBlockedWritingStderr reads the goroutines' stacks until the
// wait is parked in a write, rather than guessing how long it takes.
func waitUntilBlockedWritingStderr(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	stacks := make([]byte, 1<<20)
	for time.Now().Before(deadline) {
		n := runtime.Stack(stacks, true)
		for _, g := range strings.Split(string(stacks[:n]), "\n\n") {
			if strings.Contains(g, "waitForStartedRun") && strings.Contains(g, "internal/poll.(*FD).Write") {
				return
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("the wait never blocked writing to stderr")
}
