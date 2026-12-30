package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/pki"
	"github.com/halostat/halostat/internal/pki/pkitest"
	"github.com/halostat/halostat/internal/transport"
)

// lockedBuffer is a buffer a child process writes while the test reads.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// A whole CA rotation, P-256 to P-384, with a running hub and a connected
// node, driven by `keys rotate-ca` as an operator drives it: begin, wait
// for status, switch, wait, finish, and the node is still connected and
// trusts only the new CA (SPEC 7.5).
//
// Real binaries over a real socket, because the rotation is the join of
// three processes -- the command line writing the CA files, the hub
// reading them on its reconcile tick, and the node renewing when asked --
// and each half of it passes alone. What it shows that no unit does: the
// running hub takes up each phase without a restart, the node is asked to
// renew rather than left to its 45-day schedule, its key becomes P-384 at
// the switch, and after `finish` it can still reach the hub (it renews a
// third time, which needs both sides to accept the new CA alone).
func TestARotationCarriesARunningNodeAcross(t *testing.T) {
	runRotation(t, false)
}

// The same rotation with the hub and the node given one pki_dir root, as
// a hub host that left both at the default is (issue 1035, item 3). That
// is the arrangement 5.836 exists for: with the flat layout the node's
// renewal wrote the bundle it was sent over the hub's ca.crt, the hub saw
// its CAs change and asked again, and the node renewed until the limit.
// So beyond the rotation finishing, each program's ca.crt is checked at
// every phase -- the hub's against the node's, each certificate once --
// and the node must renew no more often than it does on separate roots.
func TestARotationOnASharedPKIRootLeavesEachProgramItsOwnBundle(t *testing.T) {
	runRotation(t, true)
}

// renewalsOnSeparateRoots is how many times the node renews across begin,
// switch and finish: once when asked at each.
const renewalsOnSeparateRoots = 3

func runRotation(t *testing.T, shared bool) {
	t.Helper()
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
	// The CA and the hub's serving key start on P-256, as every estate
	// made before 5.724 did. This build makes neither (5.789), so they
	// are written here, and the hub finishes its CA over the key it
	// finds, as a hub does. The node enrolls on P-384: its P-256 key
	// would be refused.
	write("hub/hub.yaml", fmt.Sprintf("listen: %s\nstate_dir: %[2]s/hub/state\ncache_dir: %[2]s/hub/cache\n"+
		"enrollment_mode: manual\n", addr, dir))
	hubRoot, nodeRoot := dir+"/hub/pki", dir+"/node/pki"
	if shared {
		hubRoot, nodeRoot = dir+"/pki", dir+"/pki"
	}
	write("node/node.yaml", fmt.Sprintf("hub: %s\nnode_id: rotate1\npki_dir: %s\nstate_dir: %[3]s/node/state\n"+
		"cache_dir: %[3]s/node/cache\n", addr, nodeRoot, dir))
	hubArgs := []string{"--config", dir + "/hub/hub.yaml", "--root", dir + "/hub", "--pki-dir", hubRoot}
	nodeArgs := []string{"--config", dir + "/node/node.yaml", "--root", dir + "/node"}
	hubBin, nodeBin := filepath.Join(bin, "halostat-hub"), filepath.Join(bin, "halostat-node")
	nodePKI := pki.RoleFiles(nodeRoot, pki.RoleNode)

	var hubLog, nodeLog lockedBuffer
	start := func(log *lockedBuffer, name string, args ...string) {
		t.Helper()
		cmd := exec.Command(name, args...)
		cmd.Stdout, cmd.Stderr = log, log
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	}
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
	status := func() rotationView {
		t.Helper()
		out, err := hubCmd("keys", "rotate-ca", "status", "--out", "json")
		if err != nil {
			t.Fatalf("status: %v\n%s", err, out)
		}
		var v rotationView
		if err := json.Unmarshal([]byte(out), &v); err != nil {
			t.Fatalf("status is not JSON: %v\n%s", err, out)
		}
		return v
	}
	// The P-384 generations the node trusts, which is what the rotation
	// moves; the ML-DSA-87 CA beside them (5.804) is asked separately, by
	// nodeHoldsPQ, and is expected throughout.
	hubPKI := pki.RoleFiles(hubRoot, pki.RoleHub)
	p384CAs := func(files pki.Files) []string {
		cas, err := files.ReadCAs(pki.CACertFile)
		if err != nil {
			return nil
		}
		var out []string
		for _, c := range cas {
			if !pki.IsMLDSA87(c.PublicKey) {
				out = append(out, c.Subject.CommonName)
			}
		}
		return out
	}
	nodeCAs := func() []string { return p384CAs(nodePKI) }
	// Each program's bundle at a settled phase: the hub's holds the same
	// P-384 generations the node was sent (a node's renewal writing the
	// hub's file breaks that, 5.836), and neither holds a certificate twice,
	// as the node's did on the flat layout (5.804.1). That second defect
	// needs the first: the hub's own ca.crt never holds the ML-DSA-87 CA,
	// so undoing 5.804.1 alone would not fail this check.
	bundlesAgree := func(phase string) {
		t.Helper()
		for _, side := range []struct {
			name  string
			files pki.Files
		}{{"hub", hubPKI}, {"node", nodePKI}} {
			cas, err := side.files.ReadCAs(pki.CACertFile)
			if err != nil {
				t.Errorf("%s: the %s's %s: %v", phase, side.name, side.files.Path(pki.CACertFile), err)
				continue
			}
			for i := range cas {
				for j := i + 1; j < len(cas); j++ {
					if cas[i].Equal(cas[j]) {
						t.Errorf("%s: the %s's ca.crt holds %q twice", phase, side.name, cas[i].Subject.CommonName)
					}
				}
			}
		}
		hub, node := p384CAs(hubPKI), nodeCAs()
		slices.Sort(hub)
		slices.Sort(node)
		if !slices.Equal(hub, node) {
			t.Errorf("%s: the hub's ca.crt holds %v and the node's %v", phase, hub, node)
		}
		if shared && hubPKI.Path(pki.CACertFile) == nodePKI.Path(pki.CACertFile) {
			t.Errorf("%s: the hub and the node read one ca.crt, %s", phase, hubPKI.Path(pki.CACertFile))
		}
	}
	hubPQCA := func() *x509.Certificate {
		ca, err := hubPKI.LoadPQCA(nil)
		if err != nil || ca == nil {
			t.Fatalf("the hub holds no ML-DSA-87 CA after serve: %v", err)
		}
		return ca.Cert
	}
	nodeHoldsPQ := func() bool {
		cas, err := nodePKI.ReadCAs(pki.CACertFile)
		return err == nil && slices.ContainsFunc(cas, func(c *x509.Certificate) bool { return c.Equal(hubPQCA()) })
	}
	// What the hub shows a node holding what this node holds: the chain
	// is dialled with the node's own certificate and ca.crt, through
	// transport.ClientConfig, which is what the node's agent dials with.
	shownTo := func() any {
		t.Helper()
		pair, err := nodePKI.KeyPair(pki.NodeCertFile, pki.NodeKeyFile)
		if err != nil {
			t.Fatal(err)
		}
		cas, err := nodePKI.ReadCAs(pki.CACertFile)
		if err != nil {
			t.Fatal(err)
		}
		conn, err := tls.Dial("tcp", addr, transport.ClientConfig(pair, cas, "127.0.0.1"))
		if err != nil {
			t.Fatalf("dialling the hub as the node: %v", err)
		}
		defer conn.Close()
		return conn.ConnectionState().PeerCertificates[0].PublicKey
	}
	nodeCurve := func() string {
		key, err := nodePKI.ReadKey(pki.NodeKeyFile)
		if err != nil {
			return ""
		}
		if k, ok := key.Public().(*ecdsa.PublicKey); ok {
			return k.Curve.Params().Name
		}
		return ""
	}
	nodeIssuer := func() string {
		cert, err := nodePKI.ReadCert(pki.NodeCertFile)
		if err != nil {
			return ""
		}
		return cert.Issuer.CommonName
	}

	pkitest.WriteP256CAKey(t, hubPKI)
	if err := hubPKI.WriteKey(pki.HubKeyFile, pkitest.P256Key(t)); err != nil {
		t.Fatal(err)
	}
	hubCurve := func() string {
		key, err := hubPKI.ReadKey(pki.HubKeyFile)
		if err != nil {
			return ""
		}
		if k, ok := key.Public().(*ecdsa.PublicKey); ok {
			return k.Curve.Params().Name
		}
		return ""
	}

	start(&hubLog, hubBin, append([]string{"serve", "--names", "127.0.0.1,localhost"}, hubArgs...)...)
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
		_, err := hubCmd("keys", "accept", "rotate1")
		return err == nil
	})
	if err := <-enrolled; err != nil {
		t.Fatalf("enroll: %v\n%s", err, enrollLog.String())
	}
	if ca, err := hubPKI.LoadCA(nil); err != nil {
		t.Fatal(err)
	} else if k, ok := ca.Key.Public().(*ecdsa.PublicKey); !ok || k.Curve != elliptic.P256() {
		t.Fatalf("the hub's CA is not the P-256 one written for it")
	}
	// The lab rotation found the hub serving on its first P-256 key
	// after everything else had moved (5.789). It moves at start now.
	if got := hubCurve(); got != elliptic.P384().Params().Name {
		t.Errorf("the hub serves on a %s key after starting; want P-384", got)
	}
	// The hub made an ML-DSA-87 CA at its first start, the node was sent
	// it with its first certificate, and a node holding it is shown the
	// ML-DSA chain -- having enrolled on the P-384 fingerprint, which the
	// enrollment dial could only find in the P-384 chain.
	if !nodeHoldsPQ() {
		t.Fatalf("the node was not sent the ML-DSA-87 CA with its certificate; it trusts %v", nodeCAs())
	}
	if _, ok := shownTo().(*mldsa.PublicKey); !ok {
		t.Fatal("a node holding the ML-DSA-87 CA was not shown the hub's ML-DSA chain")
	}
	bundlesAgree("after enrolling")
	start(&nodeLog, nodeBin, append([]string{"connect"}, nodeArgs...)...)

	// begin: the node is asked to renew, and is sent both CAs.
	if out, err := hubCmd("keys", "rotate-ca", "begin", "--key-algorithm", "ecdsa-p384"); err != nil {
		t.Fatalf("begin: %v\n%s", err, out)
	}
	waitFor("the node to be sent both CAs", func() bool {
		v := status()
		return v.Phase == pki.RotationTrust && v.Live == 1 && len(v.Unsent) == 0 && len(nodeCAs()) == 2
	})
	bundlesAgree("after begin")
	if out, err := hubCmd("keys", "rotate-ca", "finish"); err == nil {
		t.Fatalf("finish before switch succeeded:\n%s", out)
	}
	// 5.837: status says what it does not count while the old CA is trusted.
	if out, err := hubCmd("keys", "rotate-ca", "status"); err != nil || !strings.Contains(out, outsideCertsWarning) {
		t.Errorf("status while the old CA is trusted lacks the outside-pki_dir warning (%v):\n%s", err, out)
	}

	// switch: the node is asked again, issued by the new CA, on a P-384 key.
	if out, err := hubCmd("keys", "rotate-ca", "switch"); err != nil {
		t.Fatalf("switch: %v\n%s", err, out)
	}
	newCA := status().Issuer
	waitFor("the node and the hub to hold the new CA's certificates", func() bool {
		v := status()
		return v.Phase == pki.RotationSwitched && len(v.OldIssuer) == 0 && !v.HubCertFromOld &&
			nodeIssuer() == newCA
	})
	bundlesAgree("after switch")
	if got := nodeCurve(); got != elliptic.P384().Params().Name {
		t.Errorf("after the switch the node's key is %s, not P-384", got)
	}

	// finish: the hub trusts the new CA alone, and the node, asked once
	// more, renews -- which it could not do unless each side accepted the
	// other on the new CA alone -- and drops the old CA.
	finishOut, err := hubCmd("keys", "rotate-ca", "finish")
	if err != nil {
		t.Fatalf("finish: %v\n%s", err, finishOut)
	}
	if !strings.Contains(finishOut, outsideCertsWarning) {
		t.Errorf("finish output lacks the outside-pki_dir warning:\n%s", finishOut)
	}
	waitFor("the node to trust only the new CA", func() bool {
		v := status()
		cas := nodeCAs()
		return v.Phase == "none" && len(v.Unsent) == 0 && len(cas) == 1 && cas[0] == newCA
	})
	bundlesAgree("after finish")
	// The P-384 rotation left the ML-DSA CA where it was, and the node
	// is still shown the ML-DSA chain.
	if !nodeHoldsPQ() {
		t.Error("after the rotation the node no longer holds the ML-DSA-87 CA")
	}
	if _, ok := shownTo().(*mldsa.PublicKey); !ok {
		t.Error("after the rotation the node is not shown the ML-DSA chain")
	}
	retired, err := nodePKI.ReadRetiredCAs()
	if err != nil || len(retired) != 1 || retired[0].Subject.CommonName == newCA {
		t.Errorf("the node's retired CAs are %d (%v), not the old one", len(retired), err)
	}
	// Meant for the renewal loop of 5.836, a hub that sees its own bundle
	// change under it asking the node again and again. Not yet seen to
	// fail: the one break tried stopped the rotation at begin, earlier.
	//
	// Waited for, not read at once: the node writes the bundle the wait
	// above watches before it logs the renewal, so on a slow runner the
	// log can be one line behind. A macOS run counted 2 that way with the
	// third renewal's reconnect already logged.
	renewals := func() int { return strings.Count(nodeLog.String(), "renewed this node's certificate") }
	waitFor("the node to log each renewal", func() bool { return renewals() >= renewalsOnSeparateRoots })
	if n := renewals(); n != renewalsOnSeparateRoots {
		t.Errorf("the node renewed %d times across the rotation; on separate roots it renews %d\n--- node ---\n%s",
			n, renewalsOnSeparateRoots, nodeLog.String())
	}
}
