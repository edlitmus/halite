package transport

// Measurements for issue 937, item 1: whether a hub and a node can agree on
// SecP384r1MLKEM1024 (the CNSA 2.0 hybrid, ML-KEM-1024 with ECDH P-384), in
// a default build and in a FIPS build, and what it costs against
// X25519MLKEM768, which a default build negotiates today.
//
// Two facts about crypto/tls shape every test here, both read from the
// go1.27.4 source and both checked by the tests rather than taken on trust:
//
//   - The order of tls.Config.CurvePreferences is ignored. The library
//     ranks groups itself (curvePreferenceOrder: X25519MLKEM768,
//     SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM1024, X25519, P-256,
//     P-384, P-521) and the list only removes groups. So "prefer
//     SecP384r1MLKEM1024" cannot be said; it has to be "do not allow the
//     two groups Go ranks above it".
//   - A client sends a key share only for the first group it allows, plus
//     the ECDH half of a hybrid when that curve is allowed on its own. A
//     server whose choice the client did not send a share for asks again
//     (HelloRetryRequest), which costs a round trip. During a rollout,
//     where one side is new and the other is not, that is the cost to
//     measure, so the mixed cases below report it.
//
// The probe sets CurvePreferences on configurations built by ServerConfig
// and ClientConfig, so it bypasses approvedCurves on purpose: the question
// is what the TLS library and the module accept, which approvedCurves
// would hide.

import (
	"bytes"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/edlitmus/halite/internal/fips"
	"github.com/edlitmus/halite/internal/pki"
)

// kexGroups is every group go1.27.4 implements for the TLS version halite
// speaks, in the library's own preference order, except P-521, which SPEC
// has never listed and nobody has asked for.
var kexGroups = []tls.CurveID{
	tls.X25519MLKEM768,
	tls.SecP256r1MLKEM768,
	tls.SecP384r1MLKEM1024,
	mlkem1024,
	tls.X25519,
	tls.CurveP256,
	tls.CurveP384,
}

// mlkem1024 is MLKEM1024, the name this file used before tls.go had one.
const mlkem1024 = tls.MLKEM1024

// countingConn counts the bytes written through it, so a handshake's size
// on the wire is measured rather than worked out from the drafts.
type countingConn struct {
	net.Conn
	written *atomic.Int64
}

func (c countingConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.written.Add(int64(n))
	return n, err
}

// kexPeers holds a hub's and a node's configurations as ServerConfig and
// ClientConfig build them, with certificates of the key algorithm a
// default install issues (pki.ParseKeyAlgorithm("") is ECDSA P-384), so
// that the signature half of the handshake is the one production pays.
type kexPeers struct {
	server, client *tls.Config
}

func newKexPeers(tb testing.TB) kexPeers {
	tb.Helper()
	alg, err := pki.ParseKeyAlgorithm("")
	if err != nil {
		tb.Fatal(err)
	}
	ca, err := pki.NewCA(alg, "kex CA", time.Hour)
	if err != nil {
		tb.Fatal(err)
	}
	hubKey, err := pki.GenerateKey(alg)
	if err != nil {
		tb.Fatal(err)
	}
	hubDER, err := ca.IssueHub(hubKey, []string{"localhost"}, time.Hour)
	if err != nil {
		tb.Fatal(err)
	}
	hubKeyPEM, _ := pki.EncodeKey(hubKey)
	hubPair, err := tls.X509KeyPair(pki.EncodeCert(hubDER), hubKeyPEM)
	if err != nil {
		tb.Fatal(err)
	}
	nodeKey, err := pki.GenerateKey(alg)
	if err != nil {
		tb.Fatal(err)
	}
	csrDER, err := pki.NewNodeCSR(nodeKey, "web1.example")
	if err != nil {
		tb.Fatal(err)
	}
	csr, err := pki.DecodeCSR(pki.EncodeCSR(csrDER))
	if err != nil {
		tb.Fatal(err)
	}
	nodeDER, err := ca.IssueNode(csr, "web1.example", time.Hour)
	if err != nil {
		tb.Fatal(err)
	}
	nodeKeyPEM, _ := pki.EncodeKey(nodeKey)
	nodePair, err := tls.X509KeyPair(pki.EncodeCert(nodeDER), nodeKeyPEM)
	if err != nil {
		tb.Fatal(err)
	}
	return kexPeers{
		server: ServerConfig(hubPair, Roots{ca.Cert}, NewDenylist()),
		client: ClientConfig(nodePair, Roots{ca.Cert}, "localhost"),
	}
}

// withGroups is cfg with its key exchange limited to groups; nil leaves
// the configuration exactly as this package built it.
func withGroups(cfg *tls.Config, groups []tls.CurveID) *tls.Config {
	if groups == nil {
		return cfg
	}
	c := cfg.Clone()
	c.CurvePreferences = groups
	return c
}

type kexResult struct {
	group      tls.CurveID
	retried    bool  // the server sent a HelloRetryRequest
	clientSent int64 // bytes the node wrote during the handshake
	serverSent int64 // bytes the hub wrote during the handshake
}

// memPipe is a connected pair of in-memory connections with a buffer in
// each direction.
//
// Neither of the obvious transports measures a handshake, and both were
// tried. net.Pipe has no buffer: after a HelloRetryRequest Go's server
// writes a compatibility ChangeCipherSpec while the client writes its
// second ClientHello, both block in Write, and the handshake never ends.
// Loopback TCP works, but a socket pair per handshake on macOS put about
// 85% of the CPU profile in syscalls and left every group within noise of
// every other, X25519 alone measuring slower than the hybrid it is half of.
// A buffer in memory is what a socket gives TLS without the kernel, so the
// time per handshake here is the two TLS stacks' and nothing else's.
func memPipe() (net.Conn, net.Conn) {
	ab, ba := newMemBuf(), newMemBuf()
	return &memConn{r: ba, w: ab}, &memConn{r: ab, w: ba}
}

type memBuf struct {
	mu     sync.Mutex
	cond   *sync.Cond
	buf    bytes.Buffer
	closed bool
}

func newMemBuf() *memBuf {
	m := &memBuf{}
	m.cond = sync.NewCond(&m.mu)
	return m
}

func (m *memBuf) close() {
	m.mu.Lock()
	m.closed = true
	m.mu.Unlock()
	m.cond.Broadcast()
}

type memConn struct {
	r, w *memBuf
}

func (c *memConn) Read(p []byte) (int, error) {
	c.r.mu.Lock()
	defer c.r.mu.Unlock()
	for c.r.buf.Len() == 0 && !c.r.closed {
		c.r.cond.Wait()
	}
	if c.r.buf.Len() == 0 {
		return 0, io.EOF
	}
	return c.r.buf.Read(p)
}

func (c *memConn) Write(p []byte) (int, error) {
	c.w.mu.Lock()
	if c.w.closed {
		c.w.mu.Unlock()
		return 0, net.ErrClosed
	}
	n, _ := c.w.buf.Write(p)
	c.w.mu.Unlock()
	c.w.cond.Broadcast()
	return n, nil
}

// Close ends both directions, so a peer blocked in Read sees EOF rather
// than waiting for ever on a handshake that has failed.
func (c *memConn) Close() error {
	c.r.close()
	c.w.close()
	return nil
}

func (c *memConn) LocalAddr() net.Addr              { return memAddr{} }
func (c *memConn) RemoteAddr() net.Addr             { return memAddr{} }
func (c *memConn) SetDeadline(time.Time) error      { return nil }
func (c *memConn) SetReadDeadline(time.Time) error  { return nil }
func (c *memConn) SetWriteDeadline(time.Time) error { return nil }

type memAddr struct{}

func (memAddr) Network() string { return "mem" }
func (memAddr) String() string  { return "mem" }

// handshake runs one mutually authenticated TLS handshake between the
// two configurations over memPipe, and reports what was agreed and how
// many bytes each side put on the wire. The bytes are the TLS records, so
// they are what a socket would carry, less TCP's own headers.
func handshake(server, client *tls.Config) (kexResult, error) {
	cEnd, sEnd := memPipe()
	defer cEnd.Close()
	var cw, sw atomic.Int64
	srv := tls.Server(countingConn{sEnd, &sw}, server)
	cli := tls.Client(countingConn{cEnd, &cw}, client)
	errc := make(chan error, 1)
	go func() {
		err := srv.Handshake()
		if err != nil {
			// A server that gave up ends the client's wait too.
			sEnd.Close()
		}
		errc <- err
	}()
	cerr := cli.Handshake()
	if cerr != nil {
		cEnd.Close()
	}
	serr := <-errc
	if cerr != nil {
		return kexResult{}, fmt.Errorf("client: %w (server: %v)", cerr, serr)
	}
	if serr != nil {
		return kexResult{}, fmt.Errorf("server: %w", serr)
	}
	st := cli.ConnectionState()
	return kexResult{
		group:      st.CurveID,
		retried:    st.HelloRetryRequest,
		clientSent: cw.Load(),
		serverSent: sw.Load(),
	}, nil
}

// Each group on its own, both sides limited to it: does this build
// complete a handshake on it? Every build refuses X25519 and P-256 alone,
// by go.mod's tlskex=no256ecc (5.981). In FIPS mode the rest of the
// answer is the module's and the TLS library's, and the test records it;
// the assertions there hold what go1.27.4 does with GOFIPS140=v1.0.0,
// measured for issue 937.
func TestEachKeyExchangeGroupOnItsOwn(t *testing.T) {
	peers := newKexPeers(t)
	for _, g := range kexGroups {
		t.Run(g.String(), func(t *testing.T) {
			only := []tls.CurveID{g}
			res, err := handshake(withGroups(peers.server, only), withGroups(peers.client, only))
			t.Logf("fips mode %v, enforced %v, module %q: %v -> group %v, retried %v, node sent %d B, hub sent %d B",
				fips.Enabled(), fips.Enforced(), fips.Module(), g, res.group, res.retried, res.clientSent, res.serverSent)
			if !acceptedHere(g) {
				if err == nil {
					t.Errorf("%v completed a handshake, which acceptedHere says this build refuses", g)
				}
				return
			}
			if err != nil {
				t.Fatalf("%v: %v", g, err)
			}
			if res.group != g {
				t.Errorf("limited to %v, the handshake used %v", g, res.group)
			}
			if res.retried {
				t.Errorf("limited to %v on both sides, the server still asked again", g)
			}
		})
	}
}

// acceptedHere is which groups complete a handshake in this process. It is
// a record of a measurement, not a rule: every group outside FIPS mode,
// and in FIPS mode the groups crypto/tls's FIPS allowlist names
// (defaults_fips140.go), which leaves out X25519 alone. Measured with
// go1.27.4 and GOFIPS140=v1.0.0 under both fips140=on and fips140=only:
// the four post-quantum groups, SecP384r1MLKEM1024 among them, complete a
// handshake, and X25519 fails before a byte is written. So in a FIPS
// build it is approvedCurves, and nothing below it, that keeps a hub and a
// node off post-quantum key exchange. Whether the certificate's security
// policy covers the hybrid is a question for the certificate, not one a
// handshake can answer.
//
// Since 5.981 neither build accepts X25519 or P-256 on its own: go.mod
// sets tlskex=no256ecc, which crypto/tls applies to every handshake,
// FIPS or not. The hybrids built on them, X25519MLKEM768 and
// SecP256r1MLKEM768, are not 256-bit exchanges alone and still complete.
func acceptedHere(g tls.CurveID) bool {
	return g != tls.X25519 && g != tls.CurveP256
}

// hybridGroups is the list for a hub or node that should agree on
// SecP384r1MLKEM1024: it, with P-384 as the fallback for a peer that has
// no post-quantum group, and nothing Go ranks above it.
//
// This was first written down as the CNSA 2.0 candidate. It is not one:
// NSA's draft CNSA 2.0 TLS profile (draft-becker-cnsa2-tls-profile-06,
// section 7.2.1) requires ML-KEM-1024 on its own and has a CNSA server
// accept no other group. The hybrid stays here as the measured
// alternative, because it is what an estate that wants post-quantum key
// exchange without the CNSA profile's restrictions would choose.
var hybridGroups = []tls.CurveID{tls.SecP384r1MLKEM1024, tls.CurveP384}

// pureGroups is the CNSA 2.0 profile's key exchange: ML-KEM-1024 alone.
var pureGroups = []tls.CurveID{mlkem1024}

// transitionalGroups is what a node would offer while hubs move to
// pureGroups: every group Go implements, MLKEM1024 included, which Go does
// not enable by default. Go sends its key share for the first of them,
// X25519MLKEM768, so a pure hub has to ask again.
var transitionalGroups = []tls.CurveID{
	tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, mlkem1024,
	tls.X25519, tls.CurveP256, tls.CurveP384,
}

// oldFIPSGroups is what approvedCurves set in FIPS mode before 5.783.
var oldFIPSGroups = []tls.CurveID{tls.CurveP256, tls.CurveP384}

// oldDefaultGroups is Go 1.27's default list, which a default build used
// before 5.783 by setting none.
var oldDefaultGroups = []tls.CurveID{
	tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024,
	tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521,
}

// oldGroups is what a hub or node of the build before 5.783 allows, in
// this process's mode.
//
// The list alone no longer reproduces that build. Go ignores the order of
// CurvePreferences and uses its own, and go1.27.5 changed it
// (tlsdemote256ecc, defaults.go): P-384, P-521, X25519, then P-256, where
// go1.27.4 put X25519 and P-256 first. So a peer configured with
// oldFIPSGroups on go1.27.5 leads with a P-384 share, and the build before
// 5.783 -- compiled with go1.27.4 or earlier -- led with P-256. A case with
// an old peer therefore also sets oldToolchain, which restores go1.27.4's
// order for the process. That is faithful only because in every such case
// the new peer shares at most P-384 with the old one, so the order changes
// nothing on its side; a case where it did would need two processes.
// Found when the pin moved to go1.27.5 (DIVERGENCE 5.800): "both old" got
// P-384 and "new hub, old node" stopped asking again.
func oldGroups() []tls.CurveID {
	if fips.Restricted() {
		return oldFIPSGroups
	}
	return oldDefaultGroups
}

// The cases a rollout passes through. "new" is the configuration as this
// package builds it now (Groups); "old" is the build before 5.783, written
// out, because a nil list here would mean the new one.
func TestRolloutKeyExchange(t *testing.T) {
	peers := newKexPeers(t)
	fipsMode := fips.Restricted()
	pick := func(fipsGroup, defaultGroup tls.CurveID) tls.CurveID {
		if fipsMode {
			return fipsGroup
		}
		return defaultGroup
	}
	old := oldGroups()
	cases := []struct {
		name           string
		server, client []tls.CurveID
		want           tls.CurveID
		retried        bool
		fails          bool // no group in common: the handshake fails
		oldToolchain   bool // an old peer: use go1.27.4's group order (oldGroups)
	}{
		// Both upgraded. A default build keeps X25519MLKEM768; a FIPS
		// build moves from P-256 to SecP384r1MLKEM1024, its first group,
		// for which the node sends a share, so no second round trip.
		{name: "both new", want: pick(tls.SecP384r1MLKEM1024, tls.X25519MLKEM768)},
		// Hub first. A default node's share is for X25519MLKEM768, which
		// the new default hub still allows. A FIPS node offers P-256 and
		// P-384 and sends a P-256 share, which the new FIPS hub refuses, so
		// it asks again and they settle on P-384 until the node upgrades.
		{name: "new hub, old node", client: old, want: pick(tls.CurveP384, tls.X25519MLKEM768), retried: fipsMode, oldToolchain: true},
		// Node first. A new FIPS node's first group is SecP384r1MLKEM1024,
		// which an old FIPS hub does not allow; but with it Go sends a
		// P-384 share, the hybrid's ECDH half, because P-384 is allowed on
		// its own too. So the hub takes P-384 without asking again.
		// Measured: no HelloRetryRequest, the node's hello 2,700 bytes.
		{name: "old hub, new node", server: old, want: pick(tls.CurveP384, tls.X25519MLKEM768), oldToolchain: true},
		{name: "both old", server: old, client: old, want: pick(tls.CurveP256, tls.X25519MLKEM768), oldToolchain: true},

		// Measured for issue 937 item 1 and kept: the hybrid alone, and
		// the CNSA 2.0 profile's key exchange, ML-KEM-1024 alone.
		{name: "both hybrid", server: hybridGroups, client: hybridGroups, want: tls.SecP384r1MLKEM1024},
		{name: "both pure", server: pureGroups, client: pureGroups, want: mlkem1024},
		// The old configurations never enabled MLKEM1024, so a pure peer
		// shares nothing with them, in either direction.
		{name: "pure hub, old node", server: pureGroups, client: old, fails: true, oldToolchain: true},
		{name: "pure node, old hub", server: old, client: pureGroups, fails: true, oldToolchain: true},
		// The new ones do: a pure CNSA 2.0 node reaches a new hub at once,
		// since its only group is its first; a new node reaches a pure hub
		// after a second round trip, because its share is for its own
		// first group.
		{name: "new hub, pure node", client: pureGroups, want: mlkem1024},
		{name: "pure hub, new node", server: pureGroups, want: mlkem1024, retried: true},
		{name: "pure hub, transitional node", server: pureGroups, client: transitionalGroups, want: mlkem1024, retried: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if c.oldToolchain && os.Getenv(oldPeerChildEnv) == "" {
				runAsOldPeer(t)
				return
			}
			if c.oldToolchain {
				t.Setenv("GODEBUG", strings.TrimPrefix(os.Getenv("GODEBUG")+",tlsdemote256ecc=0", ","))
			}
			res, err := handshake(withGroups(peers.server, c.server), withGroups(peers.client, c.client))
			if c.fails {
				if err == nil {
					t.Fatalf("the handshake completed on %v; want no group in common", res.group)
				}
				t.Logf("fips mode %v: failed as expected: %v", fips.Enabled(), err)
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("fips mode %v: group %v, retried %v, node sent %d B, hub sent %d B",
				fips.Enabled(), res.group, res.retried, res.clientSent, res.serverSent)
			if res.group != c.want || res.retried != c.retried {
				t.Errorf("got %v (retried %v), want %v (retried %v)", res.group, res.retried, c.want, c.retried)
			}
		})
	}
}

// oldPeerChildEnv marks the child process runAsOldPeer starts.
const oldPeerChildEnv = "HALITE_KEX_OLD_PEER"

// runAsOldPeer runs the current subtest again in a child process started
// with tlskex=all. A build before 5.981 had no tlskex setting, so its
// peers offered and took P-256 alone; go.mod now sets tlskex=no256ecc for
// every test binary, which would hold the "old" side of this process to
// it too and turn "both old" into P-384. tlskex is immutable, so t.Setenv
// cannot lift it as it lifts tlsdemote256ecc: it has to be in the
// environment when the process starts. Faithful for the reason the
// toolchain order is: the new peer's list (Groups) has no X25519 or P-256
// on its own, so tlskex=all changes nothing on its side.
func runAsOldPeer(t *testing.T) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(self, "-test.run=^"+regexp.QuoteMeta(t.Name())+"$", "-test.count=1", "-test.v")
	cmd.Env = append(os.Environ(), oldPeerChildEnv+"=1",
		"GODEBUG="+strings.TrimPrefix(os.Getenv("GODEBUG")+",tlskex=all", ","))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("the old-peer run failed: %v\n%s", err, out)
	}
	// A pattern that matched nothing exits 0 too.
	if !strings.Contains(string(out), "--- PASS: "+t.Name()) {
		t.Fatalf("the old-peer run did not run %s:\n%s", t.Name(), out)
	}
	t.Logf("ran in a child with tlskex=all:\n%s", out)
}

// BenchmarkHandshake is one full, mutually authenticated hub-to-node
// handshake with ECDSA P-384 certificates, per key exchange group, plus
// the two rollout cases that cost a HelloRetryRequest. ns/op is both
// sides together on one machine; the hub's share is the other half of
// the question and is what BenchmarkHubKeyExchange approximates.
//
// Run it with -cpu 1 so the two sides take turns on one core and the
// figure is CPU per handshake rather than wall time with the two sides
// overlapped.
func BenchmarkHandshake(b *testing.B) {
	peers := newKexPeers(b)
	type bench struct {
		name           string
		server, client []tls.CurveID
	}
	var benches []bench
	for _, g := range kexGroups {
		if !acceptedHere(g) {
			continue
		}
		benches = append(benches, bench{g.String(), []tls.CurveID{g}, []tls.CurveID{g}})
	}
	benches = append(benches,
		bench{"new", nil, nil},
		bench{"rollout-new-hub-old-node", nil, oldGroups()},
		bench{"hybrid", hybridGroups, hybridGroups},
		bench{"rollout-hybrid-hub-old-node", hybridGroups, oldGroups()},
		bench{"pure", pureGroups, pureGroups},
		bench{"rollout-pure-hub-transitional-node", pureGroups, transitionalGroups},
	)
	for _, bb := range benches {
		b.Run(bb.name, func(b *testing.B) {
			server, client := withGroups(peers.server, bb.server), withGroups(peers.client, bb.client)
			var last kexResult
			b.ReportAllocs()
			for b.Loop() {
				res, err := handshake(server, client)
				if err != nil {
					b.Fatal(err)
				}
				last = res
			}
			b.ReportMetric(float64(last.clientSent), "node-B/hs")
			b.ReportMetric(float64(last.serverSent), "hub-B/hs")
		})
	}
}

// BenchmarkHubKeyExchange approximates the key exchange work a hub does
// per handshake for each hybrid: an ephemeral ECDH key, the shared secret
// with the node's ECDH share, and an ML-KEM encapsulation to the node's
// key. It calls crypto/ecdh and crypto/mlkem directly, not crypto/tls's
// own code, so it is a model of the hub's cost and not a measurement of
// the handshake; BenchmarkHandshake is that. What it adds is the hub's
// share on its own, which is the figure a reconnect storm turns on, since
// every node pays its side on its own machine and the hub pays all of
// them.
func BenchmarkHubKeyExchange(b *testing.B) {
	type hybrid struct {
		name  string
		curve ecdh.Curve
		kem   func() ([]byte, error) // a fresh node encapsulation key
		encap func(ek []byte) error
	}
	mk768 := func() ([]byte, error) {
		dk, err := mlkem.GenerateKey768()
		if err != nil {
			return nil, err
		}
		return dk.EncapsulationKey().Bytes(), nil
	}
	mk1024 := func() ([]byte, error) {
		dk, err := mlkem.GenerateKey1024()
		if err != nil {
			return nil, err
		}
		return dk.EncapsulationKey().Bytes(), nil
	}
	enc768 := func(ek []byte) error {
		k, err := mlkem.NewEncapsulationKey768(ek)
		if err != nil {
			return err
		}
		k.Encapsulate()
		return nil
	}
	enc1024 := func(ek []byte) error {
		k, err := mlkem.NewEncapsulationKey1024(ek)
		if err != nil {
			return err
		}
		k.Encapsulate()
		return nil
	}
	hybrids := []hybrid{
		{"X25519MLKEM768", ecdh.X25519(), mk768, enc768},
		{"SecP256r1MLKEM768", ecdh.P256(), mk768, enc768},
		{"SecP384r1MLKEM1024", ecdh.P384(), mk1024, enc1024},
		{"P384-only", ecdh.P384(), nil, nil},
		{"P256-only", ecdh.P256(), nil, nil},
		{"X25519-only", ecdh.X25519(), nil, nil},
	}
	for _, h := range hybrids {
		if h.curve == ecdh.X25519() && fips.Enforced() {
			// Under fips140=only crypto/ecdh refuses X25519 ("use of X25519
			// is not allowed in FIPS 140-only mode", checked with
			// GOFIPS140=v1.0.0), so this model has no X25519 rows there.
			// crypto/tls still completes X25519MLKEM768 in that mode, as
			// TestEachKeyExchangeGroupOnItsOwn shows: it reaches X25519
			// through the module, not through crypto/ecdh.
			continue
		}
		b.Run(h.name, func(b *testing.B) {
			nodeKey, err := h.curve.GenerateKey(rand.Reader)
			if err != nil {
				b.Fatal(err)
			}
			var ek []byte
			if h.kem != nil {
				if ek, err = h.kem(); err != nil {
					b.Fatal(err)
				}
			}
			for b.Loop() {
				hubKey, err := h.curve.GenerateKey(rand.Reader)
				if err != nil {
					b.Fatal(err)
				}
				if _, err := hubKey.ECDH(nodeKey.PublicKey()); err != nil {
					b.Fatal(err)
				}
				if h.encap != nil {
					if err := h.encap(ek); err != nil {
						b.Fatal(err)
					}
				}
			}
		})
	}
}
