package main

import (
	"crypto/md5"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/pki"
	"github.com/halostat/halostat/internal/pki/pkitest"
)

// `undo-pki-layout` on a host that runs a hub and a node on one pki_dir, with
// real binaries (DIVERGENCE 5.836.1, issue 1038): the files go back to the
// flat layout with their contents unchanged, and the next start of the new
// binaries migrates them again. What it cannot show is an older binary
// reading the result; the older build is not one this tree can compile, and
// that was run by hand (see the ledger entry).
func TestUndoPKILayoutOnASharedHostRestoresTheFlatLayoutAndTheNextStartMigratesAgain(t *testing.T) {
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

	root := filepath.Join(dir, "pki")
	writeFile := func(rel, body string) {
		t.Helper()
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	writeFile("hub/hub.yaml", fmt.Sprintf("listen: %s\nstate_dir: %[2]s/hub/state\ncache_dir: %[2]s/hub/cache\n"+
		"enrollment_mode: manual\npki_dir: %[2]s/pki\n", addr, dir))
	writeFile("node/node.yaml", fmt.Sprintf("hub: %s\nnode_id: undo1\npki_dir: %[2]s/pki\nstate_dir: %[2]s/node/state\n"+
		"cache_dir: %[2]s/node/cache\n", addr, dir))
	hubArgs := []string{"--config", dir + "/hub/hub.yaml", "--root", dir + "/hub"}
	nodeArgs := []string{"--config", dir + "/node/node.yaml", "--root", dir + "/node"}
	hubBin, nodeBin := filepath.Join(bin, "halostat-hub"), filepath.Join(bin, "halostat-node")

	var hubLog lockedBuffer
	hubCmd := func(args ...string) (string, error) {
		out, err := exec.Command(hubBin, append(args, hubArgs...)...).CombinedOutput()
		return string(out), err
	}
	nodeCmd := func(args ...string) (string, error) {
		out, err := exec.Command(nodeBin, append(args, nodeArgs...)...).CombinedOutput()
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
	startHub := func() (stop func()) {
		t.Helper()
		hub := exec.Command(hubBin, append([]string{"serve", "--names", "127.0.0.1,localhost"}, hubArgs...)...)
		hub.Stdout, hub.Stderr = &hubLog, &hubLog
		if err := hub.Start(); err != nil {
			t.Fatal(err)
		}
		stopped := false
		stop = func() {
			if !stopped {
				stopped = true
				_ = hub.Process.Kill()
				_ = hub.Wait()
			}
		}
		t.Cleanup(stop)
		waitFor("the hub to listen", func() bool {
			c, err := net.DialTimeout("tcp", addr, time.Second)
			if err == nil {
				c.Close()
			}
			return err == nil
		})
		return stop
	}
	fingerprint := func() string {
		out, err := hubCmd("keys", "fingerprint")
		if f := strings.Fields(out); err == nil && len(f) > 0 {
			return f[len(f)-1]
		}
		return ""
	}
	sum := func(rel string) string {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil {
			t.Fatal(err)
		}
		return fmt.Sprintf("%x", md5.Sum(data))
	}
	exists := func(rel string) bool {
		_, err := os.Stat(filepath.Join(root, rel))
		return err == nil
	}

	// The old flat layout, so that the first start is a migration.
	flat := pki.Files{Dir: root}
	pkitest.WriteP256CAKey(t, flat)
	if err := flat.WriteKey(pki.HubKeyFile, pkitest.P256Key(t)); err != nil {
		t.Fatal(err)
	}
	stopHub := startHub()
	var recorded string
	waitFor("the hub's CA", func() bool { recorded = fingerprint(); return recorded != "" })
	if !exists("hub/ca.key") || exists("ca.key") {
		t.Fatalf("the first start did not migrate the hub's files into hub/")
	}
	enroll := exec.Command(nodeBin, append([]string{"enroll", "--wait", "--hub-fingerprint", recorded}, nodeArgs...)...)
	var enrollLog lockedBuffer
	enroll.Stdout, enroll.Stderr = &enrollLog, &enrollLog
	if err := enroll.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = enroll.Process.Kill() })
	enrolled := make(chan error, 1)
	go func() { enrolled <- enroll.Wait() }()
	waitFor("the node's request to be accepted", func() bool {
		_, err := hubCmd("keys", "accept", "undo1")
		return err == nil
	})
	if err := <-enrolled; err != nil {
		t.Fatalf("enroll: %v\n%s", err, enrollLog.String())
	}
	stopHub()

	before := map[string]string{"ca.key": sum("hub/ca.key"), "hub.key": sum("hub/hub.key"), "node.key": sum("node/node.key")}
	hubsBundle := sum("hub/ca.crt")

	// A dry run says what it would do and does none of it.
	out, err := hubCmd("undo-pki-layout", "--dry-run")
	if err != nil || !strings.Contains(out, "would move hub/ca.key to ca.key") {
		t.Fatalf("dry run: %v\n%s", err, out)
	}
	if !exists("hub/ca.key") || exists("ca.key") {
		t.Fatalf("a dry run moved files:\n%s", out)
	}

	out, err = hubCmd("undo-pki-layout")
	t.Logf("undo-pki-layout:\n%s", out)
	if err != nil {
		t.Fatalf("undo-pki-layout: %v\n%s", err, out)
	}
	for _, want := range []string{"moved hub/ca.key to ca.key", "moved node/node.key to node.key", "does not contain \"created a new enrollment CA\""} {
		if !strings.Contains(out, want) {
			t.Errorf("the output lacks %q", want)
		}
	}
	for name, want := range before {
		if got := sum(name); got != want {
			t.Errorf("%s changed: md5 %s, was %s", name, got, want)
		}
	}
	if got := sum("ca.crt"); got != hubsBundle {
		t.Errorf("the top-level ca.crt is not the hub's bundle")
	}
	if exists("hub/ca.key") || exists("node/node.key") {
		t.Errorf("files are still in the role directories")
	}

	// Run again, by the node's binary this time. The node's trust copy differs from the hub's and was kept, so it is reported again and nothing else is.
	if out, err := nodeCmd("undo-pki-layout"); err != nil || !strings.Contains(out, "left in place: node/ca.crt") || strings.Contains(out, "moved") {
		t.Errorf("a second undo, from halostat-node: %v\n%s", err, out)
	}

	// The new binaries start on the flat layout and migrate it again.
	logBefore := len(hubLog.String())
	startHub()
	waitFor("the hub's CA", func() bool { return fingerprint() == recorded })
	if out, err := nodeCmd("renew", "--force"); err != nil {
		t.Fatalf("renew after the undo: %v\n%s", err, out)
	}
	if !exists("hub/ca.key") || exists("ca.key") || !exists("node/node.key") || exists("node.key") {
		t.Errorf("the new binaries did not migrate the flat layout again")
	}
	for name, rel := range map[string]string{"ca.key": "hub/ca.key", "hub.key": "hub/hub.key"} {
		if got := sum(rel); got != before[name] {
			t.Errorf("%s changed across the undo and the second migration", name)
		}
	}
	if strings.Contains(hubLog.String()[logBefore:], "created a new enrollment CA") {
		t.Errorf("a hub made a new CA:\n%s", hubLog.String())
	}
}
