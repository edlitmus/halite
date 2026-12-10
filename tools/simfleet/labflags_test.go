package main

import (
	"bytes"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// The two flags the relay lab after 5.808 needs, against a real hub.
//
// `run -return-after D` holds each return D after its job arrives, so that
// returns are still to come while a hub or relay is stopped; it is how a
// relay's spool gets anything to hold (SPEC 5.3). `submit -offline queue`
// sends a job that waits for the matched nodes not connected, which is how
// a job sent during a relay's outage reaches that relay's nodes once it is
// back (5.808). Neither could be asked of simfleet before.
func TestReturnAfterAndAQueuedJob(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs a hub and the harness")
	}
	if runtime.GOOS == "windows" {
		t.Skip("stops the drivers with an interrupt, which Windows cannot send to another process")
	}
	sf, root, addr := startHub(t, 20)
	dir := t.TempDir()
	common := []string{"-root", root, "-hub", addr, "-server-name", "127.0.0.1"}
	const hold = 700 * time.Millisecond

	start := func(first, out string, extra ...string) *exec.Cmd {
		var log bytes.Buffer
		cmd := exec.Command(sf, append(append([]string{"run", "-first", first, "-n", "10", "-no-submit", "-out", out,
			"-driver", first}, extra...), common...)...)
		cmd.Stdout, cmd.Stderr = &log, &log
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
		return cmd
	}
	read := func(p string) driverFile {
		var d driverFile
		_ = readJSON(p, &d)
		return d
	}
	job := func(p, jid string) (received, returned []time.Duration, ok bool) {
		for _, j := range read(p).Jobs {
			if j.JID != jid {
				continue
			}
			for _, s := range j.Sims {
				if s.Received == 0 {
					continue
				}
				received = append(received, 0)
				if s.Returned != 0 {
					returned = append(returned, time.Duration(s.Returned-s.Received))
				}
			}
			return received, returned, true
		}
		return nil, nil, false
	}

	// A policy that is not one is refused before anything is sent.
	out, err := exec.Command(sf, append([]string{"submit", "-fun", "test.ping", "-out", filepath.Join(dir, "bad.json"),
		"-offline", "later"}, common...)...).CombinedOutput()
	if err == nil || !strings.Contains(string(out), "not an offline policy") {
		t.Fatalf("-offline later: %v\n%s", err, out)
	}

	// Nodes 1-10 connect and hold each return; 11-20 are not there yet.
	a := filepath.Join(dir, "a.json")
	start("1", a, "-return-after", hold.String())
	subOut := filepath.Join(dir, "queued.json")
	out, err = exec.Command(sf, append([]string{"submit", "-fun", "test.ping", "-out", subOut, "-offline", "queue",
		"-admitted", "10", "-admit-every", "50ms", "-admit-timeout", "60s"}, common...)...).CombinedOutput()
	if err != nil {
		t.Fatalf("submit -offline queue: %v\n%s", err, out)
	}
	var sub submitFile
	if err := readJSON(subOut, &sub); err != nil {
		t.Fatal(err)
	}
	if sub.Matched != 20 || sub.Absent != 10 || sub.Offline != "queue" {
		t.Fatalf("submit wrote %+v; want 20 matched, the 10 not connected absent, and offline: queue\n%s", sub, out)
	}

	waitFor(t, "driver a's 10 returns", func() bool {
		_, ret, _ := job(a, sub.JID)
		return len(ret) == 10
	})
	if d := read(a); d.ReturnAfterSeconds != hold.Seconds() {
		t.Errorf("driver a recorded return_after_seconds %v, want %v", d.ReturnAfterSeconds, hold.Seconds())
	}
	_, ret, _ := job(a, sub.JID)
	for _, gap := range ret {
		if gap < hold {
			t.Fatalf("a return was filed %s after its job arrived, under -return-after %s", gap, hold)
		}
	}

	// The other ten connect and are sent the job the hub queued for them.
	b := filepath.Join(dir, "b.json")
	start("11", b)
	waitFor(t, "the queued job to reach nodes 11-20", func() bool {
		got, ret, _ := job(b, sub.JID)
		return len(got) == 10 && len(ret) == 10
	})
	if d := read(b); d.ReturnAfterSeconds != 0 {
		t.Errorf("driver b, run without -return-after, recorded %v", d.ReturnAfterSeconds)
	}
}
