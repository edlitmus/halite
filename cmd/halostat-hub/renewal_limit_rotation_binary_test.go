package main

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/keystore"
)

// A node that renews every time the hub's CA bundle changes is never
// refused, however many changes there are, and those renewals leave its
// whole allowance for the ones it asks for itself (DIVERGENCE 5.838; issue
// 1035, item 1).
//
// The limit of keystore.MaxSuperseded renewals exists for a node that renews
// against a bundle that never changes. Before 5.838 it counted the renewals
// the hub itself asks for, so an estate that began and aborted rotations was
// refused for doing what it was told (997's second question). Here the bundle
// changes MaxSuperseded+2 times, by `rotate-ca begin` and `abort` pairs, with
// the node's connect loop running so that each change is a renewal the hub
// asks for, and none may be refused.
//
// That much would also pass if the limit never applied at all, so the node
// is then stopped and forced to renew against the unchanged bundle until it
// is refused: exactly MaxSuperseded must succeed. Had the asked-for renewals
// counted, the first forced one would have been refused.
func TestANodeAskedToRenewByEveryBundleChangeIsNeverRefused(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs a hub and a node")
	}
	if runtime.GOOS == "windows" {
		t.Skip("stops the hub with a signal")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	for _, cmd := range []string{"halostat-hub", "halostat-node"} {
		out, err := exec.Command("go", "build", "-o", filepath.Join(bin, cmd),
			"github.com/halostat/halostat/cmd/"+cmd).CombinedOutput()
		if err != nil {
			t.Fatalf("building %s: %v\n%s", cmd, err, out)
		}
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()

	write := func(rel, body string) {
		t.Helper()
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("hub/hub.yaml", fmt.Sprintf("listen: %s\nstate_dir: %[2]s/hub/state\ncache_dir: %[2]s/hub/cache\n"+
		"enrollment_mode: manual\n", addr, dir))
	write("node/node.yaml", fmt.Sprintf("hub: %s\nnode_id: asked1\npki_dir: %[2]s/node/pki\nstate_dir: %[2]s/node/state\n"+
		"cache_dir: %[2]s/node/cache\n", addr, dir))
	hubArgs := []string{"--config", dir + "/hub/hub.yaml", "--root", dir + "/hub", "--pki-dir", dir + "/hub/pki"}
	nodeArgs := []string{"--config", dir + "/node/node.yaml", "--root", dir + "/node"}
	hubBin, nodeBin := filepath.Join(bin, "halostat-hub"), filepath.Join(bin, "halostat-node")

	var hubLog, nodeLog lockedBuffer
	hubCmd := func(args ...string) (string, error) {
		out, err := exec.Command(hubBin, append(args, hubArgs...)...).CombinedOutput()
		return string(out), err
	}
	waitFor := func(what string, ok func() bool) {
		t.Helper()
		deadline := time.Now().Add(90 * time.Second)
		for time.Now().Before(deadline) {
			if ok() {
				return
			}
			time.Sleep(200 * time.Millisecond)
		}
		t.Fatalf("waited 90s for %s\n--- hub ---\n%s\n--- node ---\n%s", what, hubLog.String(), nodeLog.String())
	}
	const refused = "which is the limit"

	// The hub makes its own P-384 CA: nothing here depends on the curve.
	hub := exec.Command(hubBin, append([]string{"serve", "--names", "127.0.0.1,localhost"}, hubArgs...)...)
	hub.Stdout, hub.Stderr = &hubLog, &hubLog
	if err := hub.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = hub.Process.Kill(); _ = hub.Wait() })

	var fingerprint string
	waitFor("the hub's CA", func() bool {
		out, err := hubCmd("keys", "fingerprint")
		if f := strings.Fields(out); err == nil && len(f) > 0 {
			fingerprint = f[len(f)-1]
		}
		return fingerprint != ""
	})
	waitFor("the hub to listen", func() bool {
		c, err := net.DialTimeout("tcp", addr, time.Second)
		if err == nil {
			c.Close()
		}
		return err == nil
	})
	enroll := exec.Command(nodeBin, append([]string{"enroll", "--wait", "--hub-fingerprint", fingerprint}, nodeArgs...)...)
	var enrollLog lockedBuffer
	enroll.Stdout, enroll.Stderr = &enrollLog, &enrollLog
	if err := enroll.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = enroll.Process.Kill() })
	enrolled := make(chan error, 1)
	go func() { enrolled <- enroll.Wait() }()
	waitFor("the node's request to be accepted", func() bool {
		_, err := hubCmd("keys", "accept", "asked1")
		return err == nil
	})
	if err := <-enrolled; err != nil {
		t.Fatalf("enroll: %v\n%s", err, enrollLog.String())
	}

	node := exec.Command(nodeBin, append([]string{"connect"}, nodeArgs...)...)
	node.Stdout, node.Stderr = &nodeLog, &nodeLog
	if err := node.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = node.Process.Kill(); _ = node.Wait() })

	renewals := func() int { return strings.Count(nodeLog.String(), "renewed this node's certificate") }
	// Each step waits for one more renewal than before it, so two steps'
	// renewals never overlap and every change is answered before the next.
	step := func(cycle int, args ...string) {
		t.Helper()
		before := renewals()
		if out, err := hubCmd(append([]string{"keys", "rotate-ca"}, args...)...); err != nil {
			t.Fatalf("cycle %d: rotate-ca %s: %v\n%s", cycle, args[0], err, out)
		}
		waitFor(fmt.Sprintf("cycle %d: the node to renew after %s", cycle, args[0]), func() bool {
			if strings.Contains(hubLog.String(), refused) {
				t.Fatalf("cycle %d: the hub refused a renewal it asked for after %s\n--- hub ---\n%s",
					cycle, args[0], hubLog.String())
			}
			return renewals() > before
		})
	}
	const cycles = keystore.MaxSuperseded/2 + 1 // two renewals each: MaxSuperseded+2 in all
	for c := 1; c <= cycles; c++ {
		step(c, "begin", "--key-algorithm", "ecdsa-p384")
		step(c, "abort")
	}
	if got := renewals(); got != 2*cycles {
		t.Errorf("the node renewed %d times across %d begin/abort pairs, want %d", got, cycles, 2*cycles)
	}
	if strings.Contains(hubLog.String()+nodeLog.String(), refused) {
		t.Fatalf("a renewal was refused during the rotations\n--- hub ---\n%s", hubLog.String())
	}

	// The connect loop is stopped first: the forced renewals below are the
	// node's own, against a bundle that no longer changes, and a running
	// loop would write the same files beside them.
	if err := node.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = node.Wait()
	const attempts = keystore.MaxSuperseded + 4
	succeeded, refusal := 0, ""
	for i := 1; i <= attempts; i++ {
		out, err := exec.Command(nodeBin, append([]string{"renew", "--force"}, nodeArgs...)...).CombinedOutput()
		if err != nil {
			refusal = string(out)
			break
		}
		succeeded++
	}
	if refusal == "" {
		t.Fatalf("%d forced renewals were all accepted; the limit is %d", attempts, keystore.MaxSuperseded)
	}
	if !strings.Contains(refusal, refused) {
		t.Fatalf("forced renewal %d failed, but not at the limit:\n%s", succeeded+1, refusal)
	}
	if succeeded != keystore.MaxSuperseded {
		t.Errorf("after %d renewals the hub asked for, %d forced renewals succeeded before the refusal, want %d:"+
			" the asked-for renewals counted against the limit", 2*cycles, succeeded, keystore.MaxSuperseded)
	}
}
