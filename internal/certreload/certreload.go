// Package certreload serves a TLS certificate from disk and picks up a
// replacement without a restart.
//
// A certificate managed by the tree is renewed in place: a state writes a
// new key and certificate to the same paths before the old one expires. A
// process that loaded the pair once at startup goes on presenting the old
// certificate until it expires, and then every client fails. The node's
// metrics listener had that defect (DIVERGENCE 5.248) and so did
// halostat-api's serving certificate (DIVERGENCE 5.250), and a relay's
// client certificate for its upstream had it on the other side of the
// handshake; this is the one implementation all three use, so that they do
// not drift apart -- the first version of it had a Windows-only bug that
// only one copy would have been fixed in.
package certreload

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"sync"
	"time"

	"github.com/halostat/halostat/internal/pki"
	"github.com/halostat/halostat/internal/tlsauth"
)

// Reloader serves a TLS certificate from disk and reads it again when
// either file changes.
//
// Without it the listener loaded the pair once, at startup, and served it
// for the life of the agent. The certificate state renews the files 30
// days before they expire (docs/metrics.md), so a renewal wrote a new
// certificate that a running agent never served, and the endpoint went on
// presenting the old one until it expired and every scrape failed -- on
// every node, about ninety days after the state first ran, unless the
// agent happened to be restarted in between. DIVERGENCE 5.248.
//
// It reads both files, at most once every few seconds, when a handshake
// asks, and compares them with the bytes of the pair it last loaded. The contents and not the file's metadata,
// because the metadata was not enough: the first version compared
// identity, modification time and size, and on Windows a key replaced by
// rename passed all three -- os.SameFile resolves a stored os.Stat result
// from its path when it is asked, so the old and new files are "the same
// file", and a key of the same length written a few milliseconds later can
// carry the same timestamp. Linux and FreeBSD caught it through the inode;
// the CI's Windows leg did not.
//
// A pair that will not load -- the key replaced and its certificate not
// yet, or a file somebody truncated -- is not served. The previous pair
// is, and the failure is said once until it changes or clears, and the
// files are tried again on the next connection. A listener that went
// dark because a renewal was half written would turn a routine renewal
// into an outage.
type Reloader struct {
	certFile, keyFile string
	info, warn        func(msg string, kv ...any)
	// what and verb are how the log lines name the certificate and what
	// is done with it: a server serves one, a client presents one.
	what, verb string
	// mldsa87 refuses a pair whose leaf is not ML-DSA-87, at startup and
	// on every reload: see NewPQ.
	mldsa87 bool
	// optional makes a pair that is not on disk no pair, rather than a
	// failure that keeps the previous one: see NewClientPQ.
	optional bool

	// recheck is the least time between two looks at the disk. Every
	// handshake used to read both files, under the lock, so a client
	// that could reach the port -- no certificate needed to start a
	// handshake -- made the listener do two file reads and serialise on
	// the mutex for each attempt (issue 321). A renewal is written 30
	// days before expiry, so noticing it a few seconds later costs
	// nothing; noticing it on every handshake cost a read per attempt.
	// now is the clock, so a test can step over the interval.
	recheck time.Duration
	now     func() time.Time

	mu              sync.Mutex
	checked         time.Time
	pair            *tls.Certificate
	certPEM, keyPEM []byte
	lastProblem     string
}

// New is a Reloader for a server's certificate: GetCertificate.
func New(certFile, keyFile string, info, warn func(string, ...any)) (*Reloader, error) {
	return load(&Reloader{certFile: certFile, keyFile: keyFile, info: info, warn: warn,
		what: "serving certificate", verb: "served"})
}

// NewPQ is a Reloader for a server's ML-DSA-87 certificate, served beside
// the P-384 one New loads (transport.ChooseLeaf). A pair whose leaf is
// not ML-DSA-87 is refused, when it is first loaded and when it is
// replaced, so that a P-384 pair put at these paths by mistake is said
// rather than served as the ML-DSA-87 chain, which every client that
// asks for that chain would then refuse (DIVERGENCE 5.804.7).
func NewPQ(certFile, keyFile string, info, warn func(string, ...any)) (*Reloader, error) {
	return load(&Reloader{certFile: certFile, keyFile: keyFile, info: info, warn: warn,
		what: "ML-DSA-87 serving certificate", verb: "served", mldsa87: true})
}

// NewClient is a Reloader for the certificate a client presents: Load,
// whose caller decides when to ask, because a client that has a
// connection open goes on being the identity it opened it with whatever
// is on disk (see transport.Client.CertFiles).
func NewClient(certFile, keyFile string, info, warn func(string, ...any)) (*Reloader, error) {
	return load(&Reloader{certFile: certFile, keyFile: keyFile, info: info, warn: warn,
		what: "client certificate", verb: "presented"})
}

// NewClientPQ is NewClient for the ML-DSA-87 pair a client presents on
// the hub's ML-DSA-87 chain, refusing a leaf that is not ML-DSA-87 as
// NewPQ does: a P-384 pair there would be presented on that chain and
// refused by a hub under GODEBUG=tlsauth=pq (DIVERGENCE 5.804.8).
//
// The pair is optional, and its absence is not a failure: Load answers nil
// while either file is missing, from the start or after the pair was
// there. A relay's pair comes and goes. It has none until its first
// renewal under the ML-DSA-87 CA, and each renewal removes the old pair
// before writing the new one, or writes none (renewal.Identity). Keeping
// the previous pair on a missing file, as a P-384 pair is kept, would
// present a certificate the upstream had just revoked, for good when no
// new one came (DIVERGENCE 5.804.9).
//
// So it never fails, and presents what is on disk or nothing: a pair
// absent, or there and unusable, is no pair -- the second said through
// warn, and never answered with the previous pair, which may be the
// revoked one -- and the files are watched as they are afterwards, so a pair written later is presented without a
// restart. A caller that dropped the reloader over a bad pair at startup
// would never see the good one the next renewal wrote.
func NewClientPQ(certFile, keyFile string, info, warn func(string, ...any)) *Reloader {
	r := &Reloader{certFile: certFile, keyFile: keyFile, info: info, warn: warn,
		what: "ML-DSA-87 client certificate", verb: "presented", mldsa87: true, optional: true,
		recheck: Interval}
	r.checked = r.clock()
	certPEM, keyPEM, err := r.read()
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			r.problem(err)
		}
		return r
	}
	pair, err := r.parse(certPEM, keyPEM)
	if err != nil {
		r.problem(err)
		r.certPEM, r.keyPEM = certPEM, keyPEM
		return r
	}
	r.pair, r.certPEM, r.keyPEM = &pair, certPEM, keyPEM
	return r
}

// Interval is how often the files are looked at: often enough that a
// renewal is served within seconds, rarely enough that a flood of
// handshakes is not a flood of reads. It is a variable so that a test of
// a caller, which reaches its Reloader only through the caller's own
// startup code, can set it to zero and see a renewal on the next
// connection; nothing in the program changes it.
var Interval = 5 * time.Second

func (r *Reloader) clock() time.Time {
	if r.now != nil {
		return r.now()
	}
	return time.Now()
}

func load(r *Reloader) (*Reloader, error) {
	r.recheck = Interval
	certPEM, keyPEM, err := r.read()
	if err != nil {
		return nil, err
	}
	pair, err := r.parse(certPEM, keyPEM)
	if err != nil {
		return nil, err
	}
	r.pair, r.certPEM, r.keyPEM = &pair, certPEM, keyPEM
	r.checked = r.clock()
	return r, nil
}

func (r *Reloader) read() ([]byte, []byte, error) {
	certPEM, err := os.ReadFile(r.certFile)
	if err != nil {
		return nil, nil, err
	}
	keyPEM, err := os.ReadFile(r.keyFile)
	if err != nil {
		return nil, nil, err
	}
	return certPEM, keyPEM, nil
}

// GetCertificate is tls.Config.GetCertificate.
func (r *Reloader) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return r.Load(), nil
}

// Load is the pair on disk if it has changed and loads, and the previous
// one otherwise. The pointer changes exactly when the pair does, so a
// caller can tell a renewal by comparing it with the last one it had.
func (r *Reloader) Load() *tls.Certificate {
	r.mu.Lock()
	defer r.mu.Unlock()
	if now := r.clock(); now.Sub(r.checked) < r.recheck {
		return r.pair
	} else {
		r.checked = now
	}
	certPEM, keyPEM, err := r.read()
	if r.optional && errors.Is(err, fs.ErrNotExist) {
		if r.pair != nil && r.info != nil {
			r.info("the "+r.what+" is no longer on disk and is no longer being "+r.verb, "cert", r.certFile)
		}
		r.pair, r.certPEM, r.keyPEM, r.lastProblem = nil, nil, nil, ""
		return nil
	}
	if err != nil {
		r.problem(err)
		return r.pair
	}
	if bytes.Equal(certPEM, r.certPEM) && bytes.Equal(keyPEM, r.keyPEM) {
		return r.pair
	}
	pair, err := r.parse(certPEM, keyPEM)
	if err != nil && r.optional {
		// None rather than the previous: that one may be the pair a
		// renewal replaced, whose serial the upstream has revoked, and a
		// renewal's removal of it need not have been seen in between.
		r.pair, r.certPEM, r.keyPEM = nil, certPEM, keyPEM
		r.problem(err)
		return nil
	}
	if err != nil {
		r.problem(err)
		return r.pair
	}
	r.pair, r.certPEM, r.keyPEM, r.lastProblem = &pair, certPEM, keyPEM, ""
	if r.info != nil {
		kv := []any{"cert", r.certFile}
		if leaf, err := x509.ParseCertificate(pair.Certificate[0]); err == nil {
			kv = append(kv, "not_after", leaf.NotAfter.UTC().Format(time.RFC3339))
		}
		r.info("the "+r.what+" changed on disk and is now being "+r.verb, kv...)
	}
	return r.pair
}

// parse loads a pair, and refuses one NewPQ cannot serve.
func (r *Reloader) parse(certPEM, keyPEM []byte) (tls.Certificate, error) {
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err == nil && r.mldsa87 && !pki.IsMLDSA87(pair.Leaf.PublicKey) {
		err = fmt.Errorf("%s holds a %T key, not ML-DSA-87", r.certFile, pair.Leaf.PublicKey)
	}
	// A pair this process could not use: under tlsauth=no256ecc, the
	// default of halostat-hub and halostat-api, a P-256 certificate is neither
	// served nor presented (5.804.10). Refused here, at start and at every
	// reload, so a P-256 pair written over a working one keeps the working
	// one, said once, rather than serving nobody (DIVERGENCE 5.804.14).
	if err == nil {
		err = tlsauth.RefusedP256(r.certFile, pair.Leaf)
	}
	return pair, err
}

// problem says a failure once, until it changes or clears.
func (r *Reloader) problem(err error) {
	if err.Error() == r.lastProblem {
		return
	}
	r.lastProblem = err.Error()
	if r.warn == nil {
		return
	}
	if r.pair == nil {
		// Only an optional pair has none (NewClientPQ).
		r.warn("the "+r.what+" on disk cannot be loaded, so none is being "+r.verb,
			"cert", r.certFile, "error", err.Error())
		return
	}
	r.warn("the "+r.what+" on disk cannot be loaded; the previous one is still being "+r.verb,
		"cert", r.certFile, "error", err.Error())
}
