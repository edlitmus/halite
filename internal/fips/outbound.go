package fips

import (
	"crypto/tls"
	"fmt"
	"net/http"
	"sync"
)

// MLKEM1024 is tls.MLKEM1024, ML-KEM-1024 with no ECDH half, by number:
// the constant arrived in Go 1.27, go.mod's language version is 1.26, and
// vet refuses the name. The pinned toolchain implements it; one that does
// not ignores the entry, which leaves the other groups working.
const MLKEM1024 = tls.CurveID(0x0202)

// ApprovedGroups is the key exchange list for FIPS mode: the groups whose
// every part is approved, SecP384r1MLKEM1024, ML-KEM-1024 and P-384 (SPEC
// 27.4, DIVERGENCE 5.783). internal/transport gives it to every listener
// and to halite's own clients; Client gives it to every connection halite
// makes to a server it does not run. One list, so that the two cannot
// drift apart. A fresh slice each time, so a caller cannot edit it.
func ApprovedGroups() []tls.CurveID {
	return []tls.CurveID{tls.SecP384r1MLKEM1024, MLKEM1024, tls.CurveP384}
}

// Client holds a configuration for an outbound connection to a server
// halite does not run -- an LDAP directory, an identity provider, a mail
// or syslog relay, a webhook, a remote source for file.managed, AWS -- to
// the approved groups when this process is in FIPS mode, and leaves it
// alone otherwise.
//
// Before DIVERGENCE 5.796 these connections took Go's own FIPS list,
// which still offers P-256, SecP256r1MLKEM768 and X25519MLKEM768, while
// SPEC 27.4 said FIPS mode held key exchange to the approved groups. It
// did, on halite's own listeners and nowhere else. The cost of holding
// them too is a third-party server that offers no P-384 and no
// SecP384r1MLKEM1024: in FIPS mode it is refused, which is what was
// chosen on 2026-12-07.
//
// Outside FIPS mode the list is not touched: the default build's
// outbound connections are a separate question from this one, and a
// third-party server is not halite's to configure.
//
// TLS 1.2 stays allowed outbound. Group selection applies to its ECDHE as
// it does to 1.3's key share.
func Client(cfg *tls.Config) *tls.Config {
	if Restricted() {
		cfg.CurvePreferences = ApprovedGroups()
	}
	return cfg
}

var (
	transportOnce sync.Once
	transport     http.RoundTripper
)

// Transport is the round tripper for an http.Client that would otherwise
// have used http.DefaultTransport: DefaultTransport itself outside FIPS
// mode, and in FIPS mode one shared clone of it whose TLS configuration
// went through Client.
//
// Shared, not built per call, because several callers make an
// http.Client per request (internal/awskms does), and a Transport per
// request is a pool of idle connections per request. FIPS mode does not
// change while a process runs, so one built on first use is the one.
func Transport() http.RoundTripper {
	if !Restricted() {
		return http.DefaultTransport
	}
	transportOnce.Do(func() {
		base, ok := http.DefaultTransport.(*http.Transport)
		if !ok {
			// Something replaced the default with a round tripper
			// this cannot configure. Refusing every request says so;
			// using it would be the exact silent gap this exists to
			// close.
			transport = refuse{fmt.Errorf("http.DefaultTransport is a %T, which cannot be held to FIPS key exchange", http.DefaultTransport)}
			return
		}
		t := base.Clone()
		t.TLSClientConfig = Client(&tls.Config{MinVersion: tls.VersionTLS12})
		transport = t
	})
	return transport
}

type refuse struct{ err error }

func (r refuse) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, r.err
}
