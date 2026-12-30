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
	"github.com/halostat/halostat/internal/pki"
	"github.com/halostat/halostat/internal/pki/pkitest"
)

// A node that renews again and again against a CA bundle that never
// changes is refused once it has used up keystore.MaxSuperseded, on real
// binaries (DIVERGENCE 5.573, and 5.838 for what does not count).
//
// #1033 showed the limit against the key store alone. This is the same
// limit reached the way an operator reaches it: `halostat-node renew --force`
// against a running hub. The node's connect loop is not running, so the hub
// is never behind the node and no renewal is one the hub asked for; every
// renewal counts. The loop is bounded, and what is asserted is where the
// refusal falls and that it tells the operator what to do (issue 1036).
func TestANodeRenewingAgainstAnUnchangedBundleIsRefusedAtTheLimit(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs a hub and a node")
	}
	// The CA starts on P-256, as an estate from before 5.724 does, and
	// halostat-hub refuses P-256 certificates by default (tlsauth=no256ecc,
	// DIVERGENCE 5.804.10). Its processes run as such an estate's must until
	// the CA is P-384: with GODEBUG=tlsauth=all, which every command started
	// here inherits.
	t.Setenv("GODEBUG", "tlsauth=all")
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
	write("node/node.yaml", fmt.Sprintf("hub: %s\nnode_id: limit1\npki_dir: %[2]s/node/pki\nstate_dir: %[2]s/node/state\n"+
		"cache_dir: %[2]s/node/cache\n", addr, dir))
	hubArgs := []string{"--config", dir + "/hub/hub.yaml", "--root", dir + "/hub", "--pki-dir", dir + "/hub/pki"}
	nodeArgs := []string{"--config", dir + "/node/node.yaml", "--root", dir + "/node"}
	hubBin, nodeBin := filepath.Join(bin, "halostat-hub"), filepath.Join(bin, "halostat-node")

	var hubLog lockedBuffer
	var enrollLog lockedBuffer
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
		// The node's side too: a CI run once failed here with a hub log
		// that never saw a request, and nothing said why (issue 1244).
		t.Fatalf("waited 90s for %s\n--- hub ---\n%s\n--- node enroll ---\n%s", what, hubLog.String(), enrollLog.String())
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
	enroll.Stdout, enroll.Stderr = &enrollLog, &enrollLog
	if err := enroll.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = enroll.Process.Kill() })
	enrolled := make(chan error, 1)
	go func() { enrolled <- enroll.Wait() }()
	waitFor("the node's request to be accepted", func() bool {
		// enroll --wait exits on an error from its first request, and the
		// one CI failure of issue 1244 spent 90s polling an accept for a
		// node that may long since have gone: say so at once, with why.
		select {
		case err := <-enrolled:
			t.Fatalf("enroll exited before it was accepted: %v\n--- hub ---\n%s\n--- node enroll ---\n%s",
				err, hubLog.String(), enrollLog.String())
		default:
		}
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
	for _, want := range []string{"which is the limit", "renewal is allowed again", "halostat-hub keys delete", "halostat-hub keys reset-renewals"} {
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

	// The way out that keeps the certificate (issue 1036, DIVERGENCE
	// 5.843). The CRL's count is what shows the replaced serials stayed
	// denied: it must not fall when they leave the node's record.
	crlCount := func() string {
		t.Helper()
		out, err := hubCmd("keys", "export-crl", "--out", filepath.Join(dir, "crl.pem"))
		if err != nil {
			t.Fatalf("export-crl: %v\n%s", err, out)
		}
		return strings.Fields(out)[1]
	}
	// The node is sent the ML-DSA-87 CA when it enrolls, so from its first
	// renewal on it holds an ML-DSA-87 certificate too, and each later
	// renewal replaces that as well (DIVERGENCE 5.804.5): one fewer of
	// those than of P-384 ones. They do not count against the limit.
	before := crlCount()
	if want := fmt.Sprint(2*keystore.MaxSuperseded - 1); before != want {
		t.Fatalf("the CRL names %s revocations before the reset, want %s", before, want)
	}
	out, err := hubCmd("keys", "reset-renewals", "limit1", "--dry-run")
	if err != nil || !strings.Contains(out, "would reset the renewals of limit1: 8 replaced serials") {
		t.Fatalf("dry run: %v\n%s", err, out)
	}
	if out, _ := hubCmd("keys", "resets", "limit1"); !strings.Contains(out, "no node's renewals have been reset") {
		t.Errorf("a dry run left an audit record:\n%s", out)
	}
	if out, err := hubCmd("keys", "reset-renewals", "limit1", "--reason", "looping test node"); err != nil ||
		!strings.Contains(out, "reset the renewals of limit1: 8 replaced serials") {
		t.Fatalf("reset: %v\n%s", err, out)
	}
	if out, err := hubCmd("keys", "reset-renewals", "limit1"); err == nil || !strings.Contains(out, "nothing to reset") {
		t.Errorf("a second reset with nothing to move: err=%v\n%s", err, out)
	}
	if out, err := hubCmd("keys", "reset-renewals", "nobody"); err == nil || !strings.Contains(out, "no such node") {
		t.Errorf("a reset of an unknown node: err=%v\n%s", err, out)
	}
	if after := crlCount(); after != before {
		t.Errorf("the CRL names %s revocations after the reset, was %s: serials left the denylist", after, before)
	}
	// Read through the product, as an operator does.
	audit, err := hubCmd("keys", "resets", "limit1")
	if err != nil || !strings.Contains(audit, "limit1") || !strings.Contains(audit, "looping test node") ||
		strings.Count(audit, "expires") != keystore.MaxSuperseded {
		t.Errorf("the audit trail is not readable through `keys resets`: %v\n%s", err, audit)
	}
	if js, _ := hubCmd("keys", "resets", "--out", "json"); !strings.Contains(js, `"account"`) {
		t.Errorf("keys resets --out json lacks the account:\n%s", js)
	}

	// Eight more renewals, and then the limit applies again.
	for i := 1; i <= keystore.MaxSuperseded; i++ {
		if out, err := exec.Command(nodeBin, append([]string{"renew", "--force"}, nodeArgs...)...).CombinedOutput(); err != nil {
			t.Fatalf("renewal %d after the reset: %v\n%s", i, err, out)
		}
	}
	if out, err := exec.Command(nodeBin, append([]string{"renew", "--force"}, nodeArgs...)...).CombinedOutput(); err == nil ||
		!strings.Contains(string(out), "which is the limit") {
		t.Errorf("the renewal after reset-plus-%d: err=%v\n%s", keystore.MaxSuperseded, err, out)
	}
	// Sixteen P-384 serials replaced, and fifteen ML-DSA-87 ones, as above.
	if got, want := crlCount(), fmt.Sprint(2*(2*keystore.MaxSuperseded)-1); got != want {
		t.Errorf("the CRL names %s revocations, want %s", got, want)
	}
}
