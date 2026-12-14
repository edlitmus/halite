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

	"github.com/edlitmus/halite/internal/keystore"
	"github.com/edlitmus/halite/internal/pki"
	"github.com/edlitmus/halite/internal/pki/pkitest"
)

// A node that renews again and again against a CA bundle that never
// changes is refused once it has used up keystore.MaxSuperseded, on real
// binaries (DIVERGENCE 5.573, and 5.838 for what does not count).
//
// #1033 showed the limit against the key store alone. This is the same
// limit reached the way an operator reaches it: `halite-node renew --force`
// against a running hub. The node's connect loop is not running, so the hub
// is never behind the node and no renewal is one the hub asked for; every
// renewal counts. The loop is bounded, and what is asserted is where the
// refusal falls and that it tells the operator what to do (issue 1036).
func TestANodeRenewingAgainstAnUnchangedBundleIsRefusedAtTheLimit(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs a hub and a node")
	}
	if runtime.GOOS == "windows" {
		t.Skip("stops the hub with a signal")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	for _, cmd := range []string{"halite-hub", "halite-node"} {
		out, err := exec.Command("go", "build", "-o", filepath.Join(bin, cmd),
			"github.com/edlitmus/halite/cmd/"+cmd).CombinedOutput()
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
	write("node/node.yaml", fmt.Sprintf("hub: %s\nnode_id: limit1\npki_dir: %[2]s/node/pki\nstate_dir: %[2]s/node/state\n"+
		"cache_dir: %[2]s/node/cache\n", addr, dir))
	hubArgs := []string{"--config", dir + "/hub/hub.yaml", "--root", dir + "/hub", "--pki-dir", dir + "/hub/pki"}
	nodeArgs := []string{"--config", dir + "/node/node.yaml", "--root", dir + "/node"}
	hubBin, nodeBin := filepath.Join(bin, "halite-hub"), filepath.Join(bin, "halite-node")

	var hubLog lockedBuffer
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
		t.Fatalf("waited 90s for %s\n--- hub ---\n%s", what, hubLog.String())
	}

	hubPKI := pki.RoleFiles(dir+"/hub/pki", pki.RoleHub)
	pkitest.WriteP256CAKey(t, hubPKI)
	if err := hubPKI.WriteKey(pki.HubKeyFile, pkitest.P256Key(t)); err != nil {
		t.Fatal(err)
	}
	// The CA and serving key are written first: this build makes neither
	// (5.789), and the hub finishes its CA over the key it finds.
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
		_, err := hubCmd("keys", "accept", "limit1")
		return err == nil
	})
	if err := <-enrolled; err != nil {
		t.Fatalf("enroll: %v\n%s", err, enrollLog.String())
	}

	// Bounded: the limit plus a margin, so a hub that never refuses fails
	// the test rather than running it forever.
	const attempts = keystore.MaxSuperseded + 4
	succeeded, refusal := 0, ""
	for i := 1; i <= attempts; i++ {
		out, err := exec.Command(nodeBin, append([]string{"renew", "--force"}, nodeArgs...)...).CombinedOutput()
		t.Logf("renewal %d: err=%v\n%s", i, err, out)
		if err != nil {
			refusal = string(out)
			break
		}
		succeeded++
	}
	if refusal == "" {
		t.Fatalf("%d renewals against an unchanged bundle were all accepted; the limit is %d", attempts, keystore.MaxSuperseded)
	}
	if succeeded != keystore.MaxSuperseded {
		t.Errorf("%d renewals succeeded before the first refusal, want %d", succeeded, keystore.MaxSuperseded)
	}
	// The text an operator reads: what happened, and what to do.
	for _, want := range []string{"which is the limit", "renewal is allowed again", "halite-hub keys delete"} {
		if !strings.Contains(refusal, want) {
			t.Errorf("the node's refusal lacks %q:\n%s", want, refusal)
		}
	}
	for _, line := range strings.Split(hubLog.String(), "\n") {
		if strings.Contains(line, "which is the limit") {
			t.Logf("hub log: %s", line)
		}
	}
	if !strings.Contains(hubLog.String(), "which is the limit") {
		t.Errorf("the hub's log does not record the refusal:\n%s", hubLog.String())
	}
}
