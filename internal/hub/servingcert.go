package hub

import (
	"crypto/tls"
	"sync/atomic"

	"github.com/edlitmus/halite/internal/transport"
)

// ServingCert is the certificate the hub presents, which its renewal
// replaces while the listener stays open.
//
// The hub loaded hub.crt once and handed the pair to the listener, so a
// renewal had nothing to replace and there was no renewal: the hub
// served the certificate it started with until the day it expired, and
// from then every node's handshake failed until somebody restarted it.
// DIVERGENCE 5.259.
//
// Not internal/certreload, which re-reads files on every handshake for a
// certificate something else renews. The hub renews this one itself and
// knows when it has, and what it serves is not the file: it carries the
// enrollment CA after the leaf, which a node enrolling for the first
// time checks its pinned fingerprint against (withCA in cmd/halite-hub).
//
// It holds two: the P-384 pair every client can verify, and, on a hub
// with an ML-DSA-87 CA, the ML-DSA-87 pair under it, which is shown only
// to a client that says it trusts that CA (transport.OffersMLDSA87).
type ServingCert struct {
	p  atomic.Pointer[tls.Certificate]
	pq atomic.Pointer[tls.Certificate]
}

// NewServingCert serves pair until Store replaces it.
func NewServingCert(pair tls.Certificate) *ServingCert {
	s := &ServingCert{}
	s.p.Store(&pair)
	return s
}

// Store replaces the certificate. A handshake already under way keeps
// the one it started with; the next one gets this.
func (s *ServingCert) Store(pair tls.Certificate) { s.p.Store(&pair) }

// Load is the certificate being served.
func (s *ServingCert) Load() *tls.Certificate { return s.p.Load() }

// StorePQ replaces the ML-DSA-87 certificate, as Store the P-384 one.
func (s *ServingCert) StorePQ(pair tls.Certificate) { s.pq.Store(&pair) }

// LoadPQ is the ML-DSA-87 certificate being served, or nil when the hub
// has none.
func (s *ServingCert) LoadPQ() *tls.Certificate { return s.pq.Load() }

// GetCertificate is tls.Config.GetCertificate: the ML-DSA-87 pair for a
// client that asks for it and can take it, and the P-384 pair for every
// other.
//
// SupportsCertificate is asked as well as OffersMLDSA87, so that the
// choice is the one crypto/tls would accept: a client in a mode that
// strikes ML-DSA from what it verifies falls back to P-384 here rather
// than failing in the handshake.
func (s *ServingCert) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if pq := s.LoadPQ(); pq != nil && hello != nil && transport.OffersMLDSA87(hello) && hello.SupportsCertificate(pq) == nil {
		return pq, nil
	}
	return s.Load(), nil
}
