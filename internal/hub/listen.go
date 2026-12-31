package hub

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/halostat/halostat/internal/pki"
	"github.com/halostat/halostat/internal/transport"
)

// Listen opens the hub's one TCP port with the transport's TLS
// configuration.
//
// Separate from Serve so that a caller -- a test, or a `serve` that
// wants to report the address it actually got -- can see the listener.
//
// The certificate is served through cert, which the hub's renewal can
// replace while the listener is open; see ServingCert.
//
// The CAs a client is verified against are cas(), asked at every
// handshake, for the same reason: a CA rotation (SPEC 7.5) changes them
// while the hub runs, and a listener built once with the CA of the day it
// started refused every node the new CA issued until it was restarted.
// The configuration is rebuilt only when the answer changes.
//
// The callback calls transport.RequireProtocol before anything else.
// ServerConfig installs that check as the configuration's own
// GetConfigForClient, but this callback replaces it, and crypto/tls never
// calls the callback of the configuration it returns: from 5.788, when
// this callback was added, until 5.803, a client that did not offer
// halite/1 -- curl, Prometheus, a browser -- completed the handshake.
func Listen(addr string, cert *ServingCert, cas func() transport.Roots, denied *transport.Denylist) (net.Listener, error) {
	if addr == "" {
		addr = fmt.Sprintf(":%d", transport.DefaultPort)
	}
	build := func(roots transport.Roots) *tls.Config {
		cfg := transport.ServerConfig(*cert.Load(), roots, denied)
		cfg.Certificates = nil
		cfg.GetCertificate = cert.GetCertificate
		return cfg
	}
	var (
		mu      sync.Mutex
		roots   = cas()
		current = build(roots)
	)
	cfg := build(roots)
	cfg.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		if _, err := transport.RequireProtocol(hello); err != nil {
			return nil, err
		}
		now := cas()
		mu.Lock()
		defer mu.Unlock()
		if !pki.SameCAs(now, roots) {
			roots, current = now, build(now)
		}
		return current, nil
	}
	tcp, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("listening on %s: %w", addr, err)
	}
	// Drained on close, so that a node whose certificate is refused reads
	// the alert rather than a reset (issue 875, transport.DrainingListener).
	return tls.NewListener(transport.DrainingListener(tcp), cfg), nil
}

// FixedRoots is a cas for Listen that never changes: a test's, or a hub's
// that is not rotating.
func FixedRoots(ca ...*x509.Certificate) func() transport.Roots {
	roots := transport.Roots(ca)
	return func() transport.Roots { return roots }
}

// Serve runs the control plane until the context ends.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	s.restoreRelayRoutes()
	srv := newHTTPServer(ctx, s.Handler())
	srv.ConnState = s.conns.track
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdown)
	}()
	err := srv.Serve(ln)

	// Serve returns the moment Shutdown closes the listener, while the
	// handlers it started are still running -- and the work the hub
	// started for itself, a queued job going out to a node that has
	// just reconnected, is not a request and is not drained by Shutdown
	// at all. A caller that waits for Serve is waiting to know both
	// have finished.
	//
	// Only on a context that has ended: a listener closed from under a
	// running hub leaves the subscribe streams open, and waiting for
	// those would never return.
	if ctx.Err() != nil {
		s.requests.wait()
		s.background.Wait()
		// After the streams have closed: a relay's that ended in the
		// shutdown moved its routes to lost, which is saved too.
		s.saveRelayRoutes()
	}

	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// newHTTPServer is the server Serve runs, with every setting it has.
// Apart from Serve so that a test can put a handler of its own behind
// the same settings: the stream limit is a property of the connection,
// and the hub has no route that holds sixty-five streams open.
func newHTTPServer(ctx context.Context, handler http.Handler) *http.Server {
	return &http.Server{
		Handler: handler,
		// SPEC 6.5's handshake timeout. There is deliberately no write
		// timeout: the subscribe stream is meant to stay open, and a
		// write deadline would cut it at a fixed age.
		ReadHeaderTimeout: transport.HandshakeTimeout,
		IdleTimeout:       transport.IdleStreamTimeout,
		// SPEC 6.5's concurrent stream limit, advertised to every peer
		// in the server's SETTINGS. Without it net/http advertised 250.
		HTTP2:       &http.HTTP2Config{MaxConcurrentStreams: transport.MaxConcurrentStreams},
		BaseContext: func(net.Listener) context.Context { return ctx },
		ErrorLog:    nil,
	}
}
