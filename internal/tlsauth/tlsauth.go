package tlsauth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"sync"
	"time"
)

// RefusesP256 reports whether this process refuses a P-256 certificate:
// whether GODEBUG=tlsauth is no256ecc or pq, by the binary's default
// (`//go:debug` in halostat-hub and halostat-api, DIVERGENCE 5.804.10) or by
// the environment it was started with.
//
// Measured, not read from the setting: one handshake, in memory, against a
// throwaway P-256 certificate. The setting's value would have to be worked
// out from the build's DefaultGODEBUG and the environment by Go's rules
// for which wins, and a copy of those rules is one more thing that can
// disagree with crypto/tls. The handshake is what crypto/tls does.
//
// It is for the checks a hub makes at startup: a P-256 enrollment CA, and
// nodes whose certificates are still P-256, which this setting locks out.
func RefusesP256() bool {
	p256Once.Do(func() { p256Refused = probeP256() != nil })
	return p256Refused
}

var (
	p256Once    sync.Once
	p256Refused bool
)

// probeP256 completes a TLS 1.3 handshake over a pipe with a self-signed
// P-256 certificate, the client trusting exactly that certificate, and
// returns what the client's handshake returned.
func probeP256() error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "p256-probe"},
		DNSNames:     []string{"p256-probe"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		return err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return err
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)

	clientEnd, serverEnd := net.Pipe()
	deadline := time.Now().Add(5 * time.Second)
	_ = clientEnd.SetDeadline(deadline)
	_ = serverEnd.SetDeadline(deadline)
	server := tls.Server(serverEnd, &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}},
		MinVersion:   tls.VersionTLS13,
	})
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = server.Handshake()
		_ = server.Close()
	}()
	client := tls.Client(clientEnd, &tls.Config{RootCAs: roots, ServerName: "p256-probe", MinVersion: tls.VersionTLS13})
	err = client.Handshake()
	_ = client.Close()
	<-done
	return err
}

// RefusedP256 is the error for a certificate among certs that is P-256,
// when this process refuses P-256 (RefusesP256), and nil otherwise. what
// names the certificates for the person reading it.
//
// Said rather than left to the handshake, which answers `tls: bad
// certificate` or `failed to verify certificate` and names neither the
// certificate nor the setting. A hub whose enrollment CA is still P-256
// (one made before DIVERGENCE 5.724) verifies no node and no operator
// under this setting, and the rotation that would take it off P-256 needs
// those nodes connected; so the remedy is the setting, until the rotation
// is done.
func RefusedP256(what string, certs ...*x509.Certificate) error {
	if !RefusesP256() {
		return nil
	}
	for _, c := range certs {
		if IsP256(c) {
			return fmt.Errorf("%s holds a P-256 certificate (%q), and this process refuses P-256 "+
				"certificates: GODEBUG tlsauth=no256ecc, the default of halostat-hub and halostat-api "+
				"(DIVERGENCE 5.804.10), so nothing that depends on it can connect; start this process "+
				"with GODEBUG=tlsauth=all until it is replaced by a P-384 one, a CA by `halostat-hub keys "+
				"rotate-ca`", what, c.Subject.CommonName)
		}
	}
	return nil
}

// IsP256 reports whether cert's key is ECDSA on P-256.
func IsP256(cert *x509.Certificate) bool {
	k, ok := cert.PublicKey.(*ecdsa.PublicKey)
	return ok && k.Curve == elliptic.P256()
}
