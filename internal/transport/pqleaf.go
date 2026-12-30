package transport

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"github.com/halostat/halostat/internal/certreload"
	"net"
	"net/http"

	"github.com/halostat/halostat/internal/pki"
)

// newHubTransportPQ is newHubTransport for a node that holds an ML-DSA-87
// certificate beside its P-384 one. It presents the ML-DSA-87 one on a
// connection where the hub showed its ML-DSA-87 chain, and the P-384 one
// on every other (issue 1209, DIVERGENCE 5.804.5).
//
// The chain the hub showed is the only sound signal. ALPN is not one: the
// hub reads ALPNMLDSA87 and never selects it, so h2 is negotiated either
// way. Nor is what the client offered, because whether the hub honours it
// is the hub's decision -- one older than 5.804 shows the P-384 chain
// whatever is asked. And the two chains are what GODEBUG=tlsauth=pq ties
// together: a P-384 leaf answering an ML-DSA-87 chain is a handshake that
// mode refuses.
//
// Go asks for the client's certificate after it has verified the server's
// (VerifyConnection, then GetClientCertificate, in one handshake),
// but neither callback can see the other's connection, and a tls.Config
// is shared by every connection a transport opens. So each dial gets a
// clone of its own, whose two callbacks share one variable. That means
// DialTLSContext, and so the handshake timeout newHubTransport has from
// http.Transport is applied here instead.
func newHubTransportPQ(cfg *tls.Config, classical, pq tls.Certificate) http.RoundTripper {
	rt := newHubTransport(cfg).(alertRecovering)
	rt.next.(*http.Transport).DialTLSContext = pqLeafDialer(cfg, classical, pq)
	return rt
}

func pqLeafDialer(cfg *tls.Config, classical, pq tls.Certificate) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		raw, err := dialDraining(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		conn := tls.Client(raw, leafChoosingConfig(cfg, classical, pq))
		hctx, cancel := context.WithTimeout(ctx, HandshakeTimeout)
		defer cancel()
		if err := conn.HandshakeContext(hctx); err != nil {
			_ = raw.Close()
			return nil, err
		}
		return conn, nil
	}
}

// leafChoosingConfig is cfg for one connection, presenting pq when the
// hub's verified chain is ML-DSA-87 and classical otherwise.
func leafChoosingConfig(cfg *tls.Config, classical, pq tls.Certificate) *tls.Config {
	one := cfg.Clone()
	one.Certificates = nil
	servedPQ := false
	one.VerifyConnection = func(state tls.ConnectionState) error {
		servedPQ = len(state.VerifiedChains) > 0 && chainIsMLDSA87(state.VerifiedChains[0])
		return nil
	}
	one.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		if servedPQ {
			return &pq, nil
		}
		return &classical, nil
	}
	return one
}

func chainIsMLDSA87(chain []*x509.Certificate) bool {
	for _, c := range chain {
		if !pki.IsMLDSA87(c.PublicKey) {
			return false
		}
	}
	return len(chain) > 0
}

// GetLeaf is tls.Config.GetCertificate for a listener whose pairs are
// read from disk: the one ChooseLeaf picks, each as it is now. pq may be
// nil, for a listener with only the P-384 pair, and is then never asked.
func GetLeaf(classical, pq *certreload.Reloader) func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	if pq == nil {
		return classical.GetCertificate
	}
	return func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		return ChooseLeaf(hello, classical.Load(), pq.Load()), nil
	}
}
