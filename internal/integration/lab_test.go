package integration

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// binDirEnv names a directory holding halostat-hub, halostat-api and
// halostat-node already built. Unset, the lab builds them from this
// module. It exists for the later steps of plan.md item 36, which run
// the scenario inside images that carry the binaries and not the
// source; nothing else about the lab reads the checkout.
const binDirEnv = "HALOSTAT_INTEGRATION_BIN"

// lab is one hub, its API, and the nodes, each a process of its own
// with its own directories under one temporary root, talking over
// loopback on ports the kernel chose. Nothing in it reads or writes the
// machine's own halostat configuration, and every process it starts is
// stopped by its handle, never by a name: the machine this runs on may
// be running the real services.
type lab struct {
	// t is the step running now, which a failure belongs to. root is
	// the whole scenario's, which owns the processes: a process started
	// in one step is used by the ones after it, and a cleanup registered
	// on the step would stop it when that step ended.
	t    *testing.T
	root *testing.T
	dir  string
	bin  string

	hubAddr string
	hubArgs []string
	hubLog  *syncBuffer
	logs    map[string]*syncBuffer

	// fingerprint is the hub's, which a node is told when it enrolls.
	fingerprint string
	// hubStarted is when the hub process was started, for the cold
	// start figure of SPEC 30.
	hubStarted time.Time
}

// buildBinaries returns a directory holding the three programs.
func buildBinaries(t *testing.T) string {
	t.Helper()
	if dir := os.Getenv(binDirEnv); dir != "" {
		for _, name := range []string{"halostat-hub", "halostat-api", "halostat-node"} {
			if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
				t.Fatalf("%s is %s, which has no %s: %v", binDirEnv, dir, name, err)
			}
		}
		return dir
	}
	bin := t.TempDir()
	for _, name := range []string{"halostat-hub", "halostat-api", "halostat-node"} {
		out, err := exec.Command("go", "build", "-o", filepath.Join(bin, name),
			"github.com/halostat/halostat/cmd/"+name).CombinedOutput()
		if err != nil {
			t.Fatalf("building %s: %v\n%s", name, err, out)
		}
	}
	return bin
}

// freeAddr is a loopback address nothing was listening on a moment ago.
// The gap between closing it and the program binding it is a race this
// lab accepts, as the other binary labs in the tree do; losing it fails
// the start loudly rather than reaching somebody else's service.
func freeAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

func newLab(t *testing.T, bin string) *lab {
	dir := t.TempDir()
	// t.TempDir's directory is made under the umask, and Ubuntu's
	// per-user-group umask (002) leaves it group-writable. Agentless
	// mode then refuses, rightly, to keep its binary under it (handbook
	// chapter 17, "When the cache is refused"); seen on system76-pc.
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	l := &lab{
		t: t, root: t, dir: dir, bin: bin,
		hubAddr: freeAddr(t),
		hubArgs: []string{"--config", dir + "/hub/hub.yaml", "--root", dir + "/hub", "--pki-dir", dir + "/hub/pki"},
		hubLog:  &syncBuffer{},
		logs:    map[string]*syncBuffer{},
	}
	l.logs["hub"] = l.hubLog
	t.Cleanup(func() {
		if t.Failed() {
			for name, log := range l.logs {
				t.Logf("---- the last of %s's log ----\n%s", name, tail(log.String(), 40))
			}
		}
	})
	return l
}

func (l *lab) path(rel string) string { return filepath.Join(l.dir, rel) }

func (l *lab) write(rel, body string) {
	l.t.Helper()
	path := l.path(rel)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		l.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		l.t.Fatal(err)
	}
}

// start runs a long-lived program, its output kept under name, and
// stops it, by its handle, when the test ends.
func (l *lab) start(name, program string, args ...string) *exec.Cmd {
	l.t.Helper()
	log := l.logs[name]
	if log == nil {
		log = &syncBuffer{}
		l.logs[name] = log
	}
	cmd := exec.Command(program, args...)
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Start(); err != nil {
		l.t.Fatalf("starting %s: %v", name, err)
	}
	l.root.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	return cmd
}

// hub runs one operator command against the lab's hub and returns its
// combined output. Bounded, so that a command that hangs fails the step
// that ran it rather than the whole package at the suite's timeout,
// which would skip every cleanup and leave the processes running.
func (l *lab) hub(args ...string) (string, error) {
	return l.hubIn(nil, args...)
}

func (l *lab) hubIn(stdin []byte, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, filepath.Join(l.bin, "halostat-hub"), append(args, l.hubArgs...)...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// waitFor polls until cond holds, failing with what it was waiting for.
func (l *lab) waitFor(what string, within time.Duration, cond func() bool) {
	l.t.Helper()
	deadline := time.Now().Add(within)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	l.t.Fatalf("timed out after %s waiting for %s", within, what)
}

// startHub starts `serve` and waits for the CA, the fingerprint and the
// listener. The policy is written before this, so the hub is started
// once; an operator certificate is issued from the CA the first start
// makes, and the policy names it already.
func (l *lab) startHub() {
	l.t.Helper()
	l.hubStarted = time.Now()
	l.start("hub", filepath.Join(l.bin, "halostat-hub"), append([]string{"serve", "--names", "127.0.0.1,localhost"}, l.hubArgs...)...)
	l.waitFor("the hub's fingerprint", 60*time.Second, func() bool {
		out, err := l.hub("keys", "fingerprint")
		if fields := strings.Fields(out); err == nil && len(fields) > 0 {
			l.fingerprint = fields[len(fields)-1]
		}
		return l.fingerprint != ""
	})
	l.waitFor("the hub to listen on "+l.hubAddr, 60*time.Second, func() bool {
		c, err := net.DialTimeout("tcp", l.hubAddr, time.Second)
		if err == nil {
			c.Close()
		}
		return err == nil
	})
}

// nodeArgs are the flags every command of one node takes.
func (l *lab) nodeArgs(id string) []string {
	return []string{"--config", l.path(id + "/node.yaml"), "--root", l.path(id)}
}

// writeNode gives a node its own directories and its own empty local
// roots. Without the roots a node falls back to the platform's default
// tree, which on a managed machine is the live estate's.
func (l *lab) writeNode(id, extra string) {
	l.write(id+"/node.yaml", fmt.Sprintf("hub: %s\nnode_id: %s\npki_dir: %[3]s/pki\nstate_dir: %[3]s/state\n"+
		"cache_dir: %[3]s/cache\nfile_roots: {base: [%[3]s/local]}\npillar_roots: {base: [%[3]s/localp]}\n%s",
		l.hubAddr, id, l.path(id), extra))
}

// enroll runs every node's `enroll --wait` at once, accepts each request
// as it arrives, and then starts each node. Concurrently, because that
// is what an operator bringing up a fleet does, and the cold start
// figure is meant to be the fleet's.
func (l *lab) enroll(ids ...string) {
	l.t.Helper()
	type pending struct {
		id   string
		log  *syncBuffer
		done chan error
	}
	var all []pending
	for _, id := range ids {
		p := pending{id: id, log: &syncBuffer{}, done: make(chan error, 1)}
		cmd := exec.Command(filepath.Join(l.bin, "halostat-node"),
			append([]string{"enroll", "--wait", "--hub-fingerprint", l.fingerprint}, l.nodeArgs(id)...)...)
		cmd.Stdout, cmd.Stderr = p.log, p.log
		if err := cmd.Start(); err != nil {
			l.t.Fatal(err)
		}
		l.root.Cleanup(func() { _ = cmd.Process.Kill() })
		go func() { p.done <- cmd.Wait() }()
		all = append(all, p)
	}
	for _, p := range all {
		l.waitFor("the request of "+p.id+" to be accepted", 60*time.Second, func() bool {
			select {
			case err := <-p.done:
				l.t.Fatalf("enroll %s ended before its request was accepted: %v\n%s", p.id, err, p.log.String())
			default:
			}
			_, err := l.hub("keys", "accept", p.id)
			return err == nil
		})
	}
	for _, p := range all {
		select {
		case err := <-p.done:
			if err != nil {
				l.t.Fatalf("enroll %s: %v\n%s", p.id, err, p.log.String())
			}
		case <-time.After(60 * time.Second):
			l.t.Fatalf("enroll %s never finished after it was accepted:\n%s", p.id, p.log.String())
		}
		l.start("node-"+p.id, filepath.Join(l.bin, "halostat-node"), append([]string{"connect"}, l.nodeArgs(p.id)...)...)
	}
}

// servingCertificate writes a self-signed P-384 certificate for
// 127.0.0.1, the API's own HTTPS identity. It is not from the enrollment
// CA, deliberately (handbook chapter 32), and nothing in halostat issues
// one, so the lab makes it the way an operator's own PKI would.
func servingCertificate(t *testing.T, certPath, keyPath string) *x509.CertPool {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "integration api"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return pool
}

// findSSHD is the sshd the agentless step runs, or why there is none.
// sshd re-executes itself and refuses a relative path, so it has to be
// found as a file rather than left to PATH.
func findSSHD() (string, error) {
	candidates := []string{"/usr/sbin/sshd", "/usr/local/sbin/sshd", "/opt/homebrew/sbin/sshd"}
	if p, err := exec.LookPath("sshd"); err == nil {
		if abs, err := filepath.Abs(p); err == nil {
			candidates = append([]string{abs}, candidates...)
		}
	}
	for _, c := range candidates {
		if info, err := os.Stat(c); err == nil && !info.IsDir() {
			return c, nil
		}
	}
	return "", errors.New("no sshd binary in PATH or at /usr/sbin, /usr/local/sbin or /opt/homebrew/sbin")
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func tail(s string, n int) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}
