package main

import (
	"context"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// appendNodeConfig adds lines to the node's configuration, which the lab
// wrote without them.
func (l *revokeLab) appendNodeConfig(lines string) {
	l.t.Helper()
	path := filepath.Join(l.dir, "node", "node.yaml")
	existing, err := os.ReadFile(path)
	if err != nil {
		l.t.Fatal(err)
	}
	l.write("node/node.yaml", string(existing)+lines)
}

// shortSocketDir is a directory with a path short enough for a Unix socket:
// sun_path is 104 bytes on FreeBSD and macOS, and the lab's t.TempDir is
// longer than that.
func shortSocketDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "hnd")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

// unixStatus fetches path from an HTTP server on a Unix socket, as
// `curl --unix-socket` does, and returns what it answered.
func unixStatus(socket, path string) (int, string, error) {
	client := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", socket)
			},
		},
	}
	res, err := client.Get("http://node" + path)
	if err != nil {
		return 0, "", err
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(body), nil
}

// A node asked for a profiling socket serves one for as long as the agent
// runs, mode 600, and removes it when the agent is stopped (SPEC 26.5,
// issue 1055). It is a real `halostat-node connect`, because the wiring in
// runConnect is the part a unit test of the socket cannot reach: the socket
// package had a test for the hub already, and the node had none of it.
func TestAConnectedNodeServesProfilesOnItsDebugSocketAndRemovesItOnStop(t *testing.T) {
	lab := newRevokeLab(t, "debug1")
	stopHub := lab.startHub()
	defer stopHub()
	lab.enroll()

	socket := filepath.Join(shortSocketDir(t), "node-debug.sock")
	lab.appendNodeConfig("debug_socket: " + socket + "\ndebug_mutex_fraction: 5\ndebug_block_rate: 10000\n")
	node, nodeLog := lab.startNode()

	deadline := time.Now().Add(30 * time.Second)
	for {
		code, body, err := unixStatus(socket, "/debug/pprof/")
		if err == nil {
			if code != http.StatusOK || !strings.Contains(body, "goroutine") || !strings.Contains(body, "mutex") {
				t.Fatalf("the index answered %d:\n%.400s", code, body)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the node never served its debug socket: %v\n%s", err, nodeLog.String())
		}
		time.Sleep(100 * time.Millisecond)
	}
	info, err := os.Lstat(socket)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode()&fs.ModeSocket == 0 || info.Mode().Perm() != 0o600 {
		t.Errorf("the socket is %v, want a socket of mode 600", info.Mode())
	}

	if err := node.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if code := waitExit(t, node, 30*time.Second, nodeLog); code != 0 {
		t.Fatalf("the node exited %d on SIGTERM\n%s", code, nodeLog.String())
	}
	if _, err := os.Lstat(socket); !os.IsNotExist(err) {
		t.Errorf("the socket is still there after the agent stopped: %v\n%s", err, nodeLog.String())
	}
}

// The mutex and block rates cost the process time and nothing could read
// what they record without the socket. The hub refuses to start; a node is
// not stopped by it, because a node that will not start over a diagnostic
// setting is one no highstate can reach to take the setting out again. It
// runs, says so, and serves nothing.
func TestANodeWithProfileRatesAndNoSocketWarnsAndStillRuns(t *testing.T) {
	lab := newRevokeLab(t, "debug2")
	stopHub := lab.startHub()
	defer stopHub()
	lab.enroll()

	lab.appendNodeConfig("debug_mutex_fraction: 5\ndebug_block_rate: 10000\n")
	node, nodeLog := lab.startNode()

	lab.waitHubLog(`"msg":"node connected","node_id":"debug2"`)
	if !strings.Contains(nodeLog.String(), "ignored without debug_socket") {
		t.Errorf("the node did not say its profile rates were ignored:\n%s", nodeLog.String())
	}
	select {
	case err := <-node.done:
		t.Fatalf("the node exited over a diagnostic setting: %v\n%s", err, nodeLog.String())
	default:
	}
}
