package transport

import (
	"context"
	"crypto/tls"
	"net"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/fips"
	"github.com/halostat/halostat/internal/pki"
)

// groupCase is one client limited to some groups, and what a listener
// holding to Groups should do with it.
type groupCase struct {
	name   string
	groups []tls.CurveID
	want   tls.CurveID // 0: refused
}

// groupCases is what every configuration that applies ApprovedCurves
// must do, in this build's mode (DIVERGENCE 5.783). A client with no
// post-quantum group and no P-384 is refused in both builds; one that
// offers P-384 gets it; a CNSA 2.0 client offering ML-KEM-1024 alone gets
// that. X25519MLKEM768 is allowed outside FIPS mode only.
func groupCases() []groupCase {
	x25519mlkem := tls.X25519MLKEM768
	if fips.Restricted() {
		x25519mlkem = 0
	}
	return []groupCase{
		{"P-256 only", []tls.CurveID{tls.CurveP256}, 0},
		{"X25519 only", []tls.CurveID{tls.X25519}, 0},
		{"SecP256r1MLKEM768 only", []tls.CurveID{tls.SecP256r1MLKEM768}, 0},
		{"P-256 and X25519", []tls.CurveID{tls.X25519, tls.CurveP256}, 0},
		{"P-384 only", []tls.CurveID{tls.CurveP384}, tls.CurveP384},
		{"MLKEM1024 only", []tls.CurveID{tls.MLKEM1024}, tls.MLKEM1024},
		{"SecP384r1MLKEM1024 only", []tls.CurveID{tls.SecP384r1MLKEM1024}, tls.SecP384r1MLKEM1024},
		{"X25519MLKEM768 only", []tls.CurveID{tls.X25519MLKEM768}, x25519mlkem},
		// A client of OpenSSL's default kind: no SecP384r1MLKEM1024, so
		// a FIPS hub gives it P-384 and a default one X25519MLKEM768.
		{"X25519MLKEM768, X25519, P-256, P-384", []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256, tls.CurveP384},
			map[bool]tls.CurveID{true: tls.CurveP384, false: tls.X25519MLKEM768}[fips.Restricted()]},
	}
}

// **The hub's port holds to the list on a real handshake**, against a
// client limited to each group in turn. Before 5.783 a default hub
// negotiated X25519 and P-256 with a client that offered only those, and
// a FIPS hub negotiated P-256 and refused ML-KEM-1024.
func TestTheHubPortAllowsOnlyTheApprovedGroups(t *testing.T) {
	peers := newKexPeers(t)
	for _, c := range groupCases() {
		t.Run(c.name, func(t *testing.T) {
			res, err := handshake(peers.server, withGroups(peers.client, c.groups))
			if c.want == 0 {
				if err == nil {
					t.Errorf("negotiated %v; want refused", res.group)
				}
				return
			}
			if err != nil {
				t.Fatalf("refused: %v", err)
			}
			if res.group != c.want {
				t.Errorf("negotiated %v, want %v", res.group, c.want)
			}
		})
	}
}

// **The node's side offers only the list too**, so it cannot settle on
// a group the hub's side would have refused had it been the one asked.
// A hub limited to P-256, as an older FIPS build is, has nothing in
// common with it; one limited to P-384 or ML-KEM-1024 has.
func TestTheNodeOffersOnlyTheApprovedGroups(t *testing.T) {
	peers := newKexPeers(t)
	for _, c := range groupCases() {
		t.Run(c.name, func(t *testing.T) {
			res, err := handshake(withGroups(peers.server, c.groups), peers.client)
			if c.want == 0 {
				if err == nil {
					t.Errorf("negotiated %v; want refused", res.group)
				}
				return
			}
			if err != nil {
				t.Fatalf("refused: %v", err)
			}
			if res.group != c.want {
				t.Errorf("negotiated %v, want %v", res.group, c.want)
			}
		})
	}
}

// **FetchCA offers the list as well.** It built its own configuration
// and never applied it, so it offered Go's default groups in both
// builds: it enrolled from a hub that allowed only P-256, and could not
// enrol from one that allowed only ML-KEM-1024, which Go does not enable
// by default.
func TestFetchCAOffersOnlyTheApprovedGroups(t *testing.T) {
	ca, err := pki.NewCA(pki.ECDSAP384, "halostat enrollment CA", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	key, err := pki.GenerateKey(pki.ECDSAP384)
	if err != nil {
		t.Fatal(err)
	}
	der, err := ca.IssueHub(key, []string{"localhost", "127.0.0.1"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	want, err := pki.FingerprintCert(ca.Cert)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range groupCases() {
		t.Run(c.name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			go func() {
				for {
					conn, err := ln.Accept()
					if err != nil {
						return
					}
					tc := tls.Server(conn, &tls.Config{
						MinVersion:       tls.VersionTLS13,
						NextProtos:       []string{ALPN, Negotiated},
						CurvePreferences: c.groups,
						Certificates: []tls.Certificate{{
							Certificate: [][]byte{der, ca.Cert.Raw},
							PrivateKey:  key,
						}},
					})
					_ = tc.Handshake()
					_ = tc.Close()
				}
			}()
			got, err := FetchCA(context.Background(), "https://"+ln.Addr().String(), want, 5*time.Second)
			if c.want == 0 {
				if err == nil {
					t.Error("fetched the CA from a hub that allows only this; want refused")
				}
				return
			}
			if err != nil || got == nil || !got.Equal(ca.Cert) {
				t.Errorf("fetching from a hub that allows this: %v", err)
			}
		})
	}
}

// Groups is a set this build decides, and a caller's copy is its own.
func TestGroupsIsAFreshCopy(t *testing.T) {
	a := Groups()
	a[0] = tls.X25519
	if Groups()[0] == tls.X25519 {
		t.Error("editing the slice Groups returned changed the build's list")
	}
}
