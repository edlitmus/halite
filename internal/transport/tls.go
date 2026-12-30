// Package transport is the substrate of SPEC section 6: HTTP/2 over TLS
// 1.3 with mutual X.509 authentication, on one TCP port.
//
// Everything here is crypto/tls and net/http. Section 6.1 records why at
// length, and the short version is that framing, multiplexing, flow
// control, authentication, confidentiality, integrity, replay
// resistance, and peer identity are each present in the standard library
// and were each hand-rolled by the thing this replaces.
//
// There is no plaintext mode. Not for loopback, not for a test, not
// behind a flag — section 6.1 is explicit that such a setting is
// invariably found in production, and the way to be sure of that is for
// it not to exist.
package transport

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"slices"
	"sync"

	"github.com/halostat/halostat/internal/fips"
	"github.com/halostat/halostat/internal/pki"
)

// ALPN is the protocol identifier of SPEC 6.1. A peer that does not
// offer it is rejected at handshake, which keeps a stray HTTPS client
// from reaching any endpoint at all.
const ALPN = "halite/1"

// Negotiated is the protocol actually selected, and it is "h2" rather
// than ALPN.
//
// net/http runs its bundled HTTP/2 server only for the exact identifier
// "h2": a connection that negotiates anything else is closed without a
// byte of HTTP, and there is no exported way to register another name
// for it. Offering "halite/1" and selecting it would therefore mean
// either giving up HTTP/2 or vendoring an HTTP/2 implementation, and
// SPEC section 6.1 wants HTTP/2 more than it wants the string.
//
// So halite/1 stays mandatory in the offer -- RequireProtocol below
// refuses a ClientHello without it, at the handshake, which is the
// effect section 6.1 asks the identifier for -- and h2 is what gets
// selected. Recorded in DIVERGENCE.md.
const Negotiated = "h2"

// ALPNMLDSA87 is offered beside ALPN by a client that trusts the hub's
// ML-DSA-87 CA, and asks the hub for its ML-DSA-87 chain (DIVERGENCE
// 5.804). The hub never selects it; it only reads it.
//
// The user's decision was that Go should pick the chain by the client's
// signature_algorithms. That alone is not enough, and would have locked
// out every node of this build until it renewed: a Go 1.27 client offers
// ML-DSA-87 by default, whatever its RootCAs hold, so a node that had not
// yet been sent the ML-DSA CA would be shown a chain it cannot verify and
// refuse the hub. TLS 1.3's certificate_authorities extension is how a
// client says which roots it holds, and Go does not send it. So the
// client says it here: a node offers this exactly when its CA bundle
// holds an ML-DSA-87 CA (Roots.TrustsMLDSA87), and the hub shows the
// ML-DSA chain exactly when this is offered and the client's
// signature_algorithms admit ML-DSA-87 (OffersMLDSA87). A client that
// offers neither -- an older node, OpenSSL, the enrollment dial, which
// has only the pinned P-384 CA -- is shown the P-384 chain as before.
const ALPNMLDSA87 = "halite/1+ml-dsa-87"

// OffersMLDSA87 reports whether a ClientHello asks for the hub's ML-DSA-87
// chain and can verify it: ALPNMLDSA87 offered, and ML-DSA-87 among the
// signature algorithms. See ALPNMLDSA87.
func OffersMLDSA87(hello *tls.ClientHelloInfo) bool {
	return slices.Contains(hello.SupportedProtos, ALPNMLDSA87) &&
		slices.Contains(hello.SignatureSchemes, tls.MLDSA87)
}

// ChooseLeaf is which of a listener's two pairs a client is shown: pq,
// the ML-DSA-87 pair, or classical, the P-384 one. pq may be nil, for a
// listener that has only the one.
//
// pq goes to a client that asks for it (OffersMLDSA87), and to a client
// that cannot take classical at all, which is one under GODEBUG=tlsauth=pq:
// its signature_algorithms hold ML-DSA alone, and it would refuse every
// P-384 chain anyway. Every other client is shown classical, as before
// there was a pq. Offering ML-DSA-87 is not enough on its own: a Go 1.27
// client offers it by default, whatever roots it holds, so a Prometheus or
// a browser that trusts only the P-384 CA would be shown a chain it cannot
// verify (see ALPNMLDSA87). The hub's port, the API's and a node's
// metrics_listen all choose here, so that what one shows a client is what
// the others would (DIVERGENCE 5.804.7).
//
// SupportsCertificate is asked of pq before it is chosen, so that a client
// that can take neither gets classical and the failure crypto/tls would
// give it rather than one this made.
func ChooseLeaf(hello *tls.ClientHelloInfo, classical, pq *tls.Certificate) *tls.Certificate {
	if pq == nil || hello == nil || hello.SupportsCertificate(pq) != nil {
		return classical
	}
	if OffersMLDSA87(hello) || hello.SupportsCertificate(classical) != nil {
		return pq
	}
	return classical
}

// DefaultPort is SPEC 6.1's one TCP port.
const DefaultPort = 4510

// Denylist holds revoked certificate serials.
//
// SPEC 7.4: revocation is immediate and does not depend on a CRL
// propagating, so the check is in the handshake rather than in a list
// the peer is trusted to have fetched.
type Denylist struct {
	mu      sync.RWMutex
	serials map[string]string
}

func NewDenylist() *Denylist { return &Denylist{serials: map[string]string{}} }

// Revoke adds a serial, with the reason an operator gave.
func (d *Denylist) Revoke(serial, reason string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.serials[serial] = reason
}

// Allow removes a serial, for a revocation entered in error.
func (d *Denylist) Allow(serial string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.serials, serial)
}

// Revoked reports whether a serial is denied, and why.
func (d *Denylist) Revoked(serial string) (string, bool) {
	if d == nil {
		return "", false
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	reason, ok := d.serials[serial]
	return reason, ok
}

// Serials lists what is revoked, for `keys list` and the CRL.
func (d *Denylist) Serials() map[string]string {
	d.mu.RLock()
	defer d.mu.RUnlock()
	out := make(map[string]string, len(d.serials))
	for k, v := range d.serials {
		out[k] = v
	}
	return out
}

// ServerConfig builds the hub's TLS configuration.
//
// Client certificates are requested and verified. Two endpoints are
// reachable without one, `/v1/health` and `/v1/enroll`, which is why the
// requirement is VerifyClientCertIfGiven rather than RequireAndVerify:
// the route decides, and every other one refuses an anonymous peer.
// This said health was the only one, and SPEC 25.1 that nothing parsed
// before authentication, while enroll was parsing a CSR for anyone
// (DIVERGENCE 5.399). internal/hub's anonymous_test holds the list.
func ServerConfig(cert tls.Certificate, cas Roots, denied *Denylist) *tls.Config {
	pool := cas.pool()
	cfg := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		NextProtos:       []string{Negotiated},
		Certificates:     []tls.Certificate{cert},
		ClientAuth:       tls.VerifyClientCertIfGiven,
		ClientCAs:        pool,
		VerifyConnection: verifyNotRevoked(denied),
	}
	cfg.GetConfigForClient = RequireProtocol
	return approvedCurves(cfg)
}

// Roots is the set of enrollment CAs a connection is verified against:
// the hub's ClientCAs, a node's RootCAs.
//
// A set because a CA rotation has two generations in flight (SPEC 7.5):
// the hub accepts certificates from both while the fleet moves, and a
// node trusts both until the hub has moved its own certificate. Every
// one of these was a pool of exactly one CA, so there was no way to be in
// the middle of a rotation at all (DIVERGENCE 5.787).
type Roots []*x509.Certificate

// TrustsMLDSA87 reports whether any CA in r is ML-DSA-87: whether this
// client can verify the hub's post-quantum chain, and so offers
// ALPNMLDSA87.
func (r Roots) TrustsMLDSA87() bool {
	return slices.ContainsFunc(r, func(c *x509.Certificate) bool { return pki.IsMLDSA87(c.PublicKey) })
}

// protos is what a client offers: ALPN always, ALPNMLDSA87 when it can
// verify that chain, and Negotiated.
func (r Roots) protos() []string {
	if r.TrustsMLDSA87() {
		return []string{ALPN, ALPNMLDSA87, Negotiated}
	}
	return []string{ALPN, Negotiated}
}

func (r Roots) pool() *x509.CertPool {
	pool := x509.NewCertPool()
	for _, c := range r {
		pool.AddCert(c)
	}
	return pool
}

// approvedCurves sets the key exchange groups of SPEC 25.3 and 27.4.
//
// The lists follow the NSA advisory "Immediate Actions to Push Toward
// Post-Quantum" (PP-26-4956, December 2026) and the profile chosen from
// it on 2026-12-04: CNSA 1.0 wherever halostat chooses, which for key
// exchange means P-384, plus the post-quantum hybrids of RFC 10024. The
// advisory's step 2 asks for post-quantum settings where available and
// the strongest approved classical option otherwise, and lets a hybrid
// through if it is configured to RFC 10024; its step 1 flags every curve
// but P-384 and P-521 for ECDH, X25519 included.
//
//   - Default build: X25519MLKEM768, SecP384r1MLKEM1024, MLKEM1024, P-384.
//     Go and OpenSSL 3.5+ clients get X25519MLKEM768, as before; a client
//     that offers ML-KEM-1024 alone (a CNSA 2.0 client) gets it; a client
//     with no post-quantum group gets P-384 where it used to get X25519.
//   - FIPS build: SecP384r1MLKEM1024, MLKEM1024, P-384. Both halves of
//     every group are FIPS-approved (ML-KEM is FIPS 203, P-384 ECDH is SP
//     800-56A). X25519MLKEM768 is left out although Go's FIPS mode allows
//     it: its classical half is not approved, and the advisory flags it.
//
// X25519 and P-256 are gone as classical fallbacks in both builds, and
// with them SecP256r1MLKEM768. Every client measured for issue 937
// offers P-384, LibreSSL's curl and Ubuntu 24.04's OpenSSL 3.0 included,
// so what this refuses is a client configured to offer nothing else.
//
// Two things about crypto/tls decide what this can and cannot say:
//
//   - The order of CurvePreferences is ignored. Go ranks groups itself
//     (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM1024,
//     P-384, P-521, X25519, P-256 since go1.27.5; X25519 and P-256 came
//     before P-384 until then, and still do under tlsdemote256ecc=0) and
//     the list only removes some. So the list is a set, and a peer that
//     allows a higher-ranked group gets it.
//   - A Go client sends a key share for its highest-ranked group, plus
//     the ECDH half of a hybrid when that curve is allowed on its own.
//     go1.27.5 also adds a P-384 share beside X25519MLKEM768, but only
//     for a configuration with no CurvePreferences (clientKeyShares), so
//     never for these. A server that allows neither asks again, which costs a round trip on
//     every connection, not once. In a FIPS estate that happens while the
//     hub is upgraded and a node is not: the old node's share is P-256.
//     The other way round the new node's P-384 share is taken at once.
//     Either way they settle on P-384 until both sides are upgraded
//     (TestRolloutKeyExchange).
//
// Setting the list also takes the choice away from GODEBUG tlsmlkem and
// tlssecpmlkem, which only edit Go's default list: an explicit one is
// used as it is. That is deliberate: a post-quantum group should not be
// turned off by an environment variable on one machine.
//
// TLS 1.3 cipher suites are not part of this: Go selects them itself and
// ignores tls.Config.CipherSuites for 1.3. The two SPEC 25.3 names are
// two of the three Go offers, and the module drops the third in FIPS
// mode. DIVERGENCE 1.10 records that this half is the module's to
// enforce and not this build's.
func approvedCurves(cfg *tls.Config) *tls.Config { return ApprovedCurves(cfg) }

// ApprovedCurves is approvedCurves for a configuration outside this
// package: the API listener, the node's metrics listener, and anything
// else that must hold to SPEC 25.3 and 27.4.
func ApprovedCurves(cfg *tls.Config) *tls.Config {
	cfg.CurvePreferences = Groups()
	return cfg
}

// Groups is the key exchange list this build allows; see approvedCurves.
// A fresh slice each time, so a caller cannot edit the build's list.
func Groups() []tls.CurveID {
	if fips.Restricted() {
		return fips.ApprovedGroups()
	}
	return []tls.CurveID{tls.X25519MLKEM768, tls.SecP384r1MLKEM1024, tls.MLKEM1024, tls.CurveP384}
}

// RequireProtocol refuses a ClientHello that does not offer halite/1.
//
// Returning a nil configuration keeps the one the listener was built
// with; returning an error ends the handshake before a certificate is
// exchanged, so a stray HTTPS client never reaches an endpoint.
//
// Exported because ServerConfig installing it is not enough on its own.
// crypto/tls calls GetConfigForClient on the listener's configuration
// only, never on the one that callback returns, so a listener that sets
// its own callback -- hub.Listen, to follow a CA rotation -- has to call
// this from it. hub.Listen did not, from 5.788 until 5.803, and the
// hub's port answered any client at all (DIVERGENCE 5.803).
func RequireProtocol(hello *tls.ClientHelloInfo) (*tls.Config, error) {
	if slices.Contains(hello.SupportedProtos, ALPN) {
		return nil, nil
	}
	return nil, fmt.Errorf("peer %s does not speak %s (it offered %v)",
		hello.Conn.RemoteAddr(), ALPN, hello.SupportedProtos)
}

// ClientConfig builds a node's TLS configuration.
func ClientConfig(cert tls.Certificate, cas Roots, serverName string) *tls.Config {
	pool := cas.pool()
	return approvedCurves(&tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		NextProtos:   cas.protos(),
		Certificates: []tls.Certificate{cert},
		RootCAs:      pool,
		ServerName:   serverName,
	})
}

// EnrollConfig is the configuration a node uses before it has a
// certificate: it verifies the hub and presents nothing.
//
// This is the one anonymous client, and it exists so that enrollment can
// happen at all. It still verifies the hub against the CA the operator
// pinned, so an unenrolled node cannot be talked to by anything else.
func EnrollConfig(cas Roots, serverName string) *tls.Config {
	pool := cas.pool()
	return approvedCurves(&tls.Config{
		MinVersion: tls.VersionTLS13,
		MaxVersion: tls.VersionTLS13,
		NextProtos: cas.protos(),
		RootCAs:    pool,
		ServerName: serverName,
	})
}

// verifyNotRevoked rejects a peer whose serial is on the denylist, at
// the handshake, before any handler sees the connection.
//
// It is a VerifyConnection and not a VerifyPeerCertificate because Go
// does not call the second on a resumed connection: a node holding a
// session ticket from before its revocation completed the handshake on
// it, and only the hub's per-request check stopped it (issue 718, the
// transport package's TestARevokedNodeCannotResumeASessionItHeld).
// VerifyConnection runs on every connection, and a failure there is the
// same `bad certificate` alert, so a node reads it as it always has.
func verifyNotRevoked(denied *Denylist) func(tls.ConnectionState) error {
	return func(state tls.ConnectionState) error {
		if denied == nil {
			return nil
		}
		for _, chain := range state.VerifiedChains {
			if len(chain) == 0 {
				continue
			}
			serial := pki.SerialString(chain[0])
			if reason, revoked := denied.Revoked(serial); revoked {
				id, _ := pki.NodeIDFromCert(chain[0])
				return fmt.Errorf("the certificate for %s (serial %s) is revoked: %s", id, serial, reason)
			}
		}
		return nil
	}
}
