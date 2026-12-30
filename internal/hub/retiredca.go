package hub

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"sync"

	"github.com/halostat/halostat/internal/pki"
)

// A connection outlives the handshake that admitted it, and a CA rotation
// (SPEC 7.5) can stop trusting the CA that admitted it while it is open.
//
// The listener asks which CAs to trust at every ClientHello (Listen), so
// after `keys rotate-ca finish` a certificate from the retired CA cannot
// open a connection. One it had already opened went on being served: the
// reconcile loop's OnCAChange renewed the hub's own certificate and
// nothing else, authenticated and operator checked only the revocation
// denylist, and the server has no write timeout, so an HTTP/2 connection
// kept busy is never closed. A node cut off by `finish --force`, or an
// operator certificate from the old CA that `status` cannot see, or one
// minted with the old CA's key -- the usual reason to rotate -- kept its
// node's or its operator's access for as long as it kept the connection.
// The revocation check is per request for the same reason (the comment on
// authenticated). Security audit finding 49; DIVERGENCE 5.863.
//
// Two halves, because either alone leaves a gap. The check on every
// request refuses what arrives on such a connection, but a node's
// subscribe stream is one request, admitted once and then held open, and
// would go on carrying jobs to it. So the reconcile loop also closes the
// connections themselves when the CAs change.

// errRetiredCA is the refusal: the certificate chains to no CA the hub
// trusts now.
var errRetiredCA = errors.New("this certificate is from a CA the hub no longer trusts " +
	"(`keys rotate-ca` retired it); enroll again, or renew before the rotation finishes")

// trustedNow is the CAs a client must chain to now: ca.crt as the
// reconcile loop last read it, and the ML-DSA-87 CA (CASet.ClientCAs). It
// falls back to the one CA the authority started with if the files cannot
// be read, as the listener does
// (hubContext.trustedCAs), so that a moment's unreadable ca.crt refuses
// nothing the handshake would have admitted.
func (s *Server) trustedNow() []*x509.Certificate {
	if set, err := s.Authority.CAs(); err == nil {
		return set.ClientCAs()
	}
	if s.Authority.CA != nil {
		return []*x509.Certificate{s.Authority.CA.Cert}
	}
	return nil
}

// chainsToTrusted reports whether one of the chains the handshake verified
// ends at a CA in trusted. The chain's last certificate is the root the
// handshake found, which is a certificate from the trusted set of that
// moment; comparing it by its bytes asks whether that same CA is still
// trusted, without verifying a signature on every request.
func chainsToTrusted(chains [][]*x509.Certificate, trusted []*x509.Certificate) bool {
	for _, chain := range chains {
		if len(chain) == 0 {
			continue
		}
		root := chain[len(chain)-1]
		for _, ca := range trusted {
			if root.Equal(ca) {
				return true
			}
		}
	}
	return false
}

// fromRetiredCA reports whether the request's connection was admitted by a
// CA the hub no longer trusts. A request with no verified chain was not
// admitted by a CA at all, and is left to the caller, which refuses it
// for having no certificate.
func (s *Server) fromRetiredCA(r *http.Request) bool {
	if s.Authority == nil || r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
		return false
	}
	return !chainsToTrusted(r.TLS.VerifiedChains, s.trustedNow())
}

// conns is every connection the hub's server holds that has carried a
// request, so that a CA change can close the ones a retired CA admitted.
//
// A connection is added when it becomes active, not when it is accepted:
// by then its handshake is complete, so asking for its state does not wait
// on a handshake a slow client is still in, and the reconcile loop is not
// held up by one.
type conns struct {
	mu  sync.Mutex
	set map[*tls.Conn]struct{}
}

// track is the http.Server's ConnState.
func (c *conns) track(conn net.Conn, state http.ConnState) {
	tc, ok := conn.(*tls.Conn)
	if !ok {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	switch state {
	case http.StateActive, http.StateIdle:
		if c.set == nil {
			c.set = map[*tls.Conn]struct{}{}
		}
		c.set[tc] = struct{}{}
	case http.StateClosed, http.StateHijacked:
		delete(c.set, tc)
	}
}

// closeUntrusted closes every tracked connection whose certificate chains
// to no CA in trusted, and says how many it closed. A connection with no
// verified chain carries no client certificate -- health and enroll -- and
// is left open: no CA admitted it, so retiring one changes nothing for it.
func (c *conns) closeUntrusted(trusted []*x509.Certificate) int {
	c.mu.Lock()
	var stale []*tls.Conn
	for tc := range c.set {
		cs := tc.ConnectionState()
		if !cs.HandshakeComplete || len(cs.VerifiedChains) == 0 {
			continue
		}
		if !chainsToTrusted(cs.VerifiedChains, trusted) {
			stale = append(stale, tc)
		}
	}
	c.mu.Unlock()
	for _, tc := range stale {
		_ = tc.Close()
	}
	return len(stale)
}

// closeRetiredConns is the reconcile loop's half: when the CAs have
// changed, close what a CA no longer among them admitted.
func (s *Server) closeRetiredConns(set *pki.CASet) {
	if n := s.conns.closeUntrusted(set.ClientCAs()); n > 0 {
		s.info("closed connections whose certificate is from a CA the hub no longer trusts",
			"connections", n, "trusted", pki.Names(set.ClientCAs()))
	}
}
