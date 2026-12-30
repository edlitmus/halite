package main

import (
	"context"
	"crypto/x509"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/cli"
	"github.com/halostat/halostat/internal/doctor"
	"github.com/halostat/halostat/internal/pki"
	"github.com/halostat/halostat/internal/pki/pkitest"
)

// After a CA rotation a node's ca.crt holds the new CA and the one it
// pinned at first contact is in ca-retired.crt (pki.AdoptCABundle). A
// node that keeps `hub_fingerprint` in its configuration -- as a
// configuration-managed one does -- has to go on starting: the pin is
// held to every CA the node has trusted. And `hub_ca_file`, documented as
// not read once enrollment has succeeded, is not: it was read ahead of
// ca.crt on every connection, so a rotation would never have reached a
// node configured with one (DIVERGENCE 5.787).
func TestAPinnedNodeFollowsARotation(t *testing.T) {
	old := pkitest.P256CA(t, "halostat enrollment CA", time.Hour)
	next, err := pki.NewCA(pki.ECDSAP384, "halostat enrollment CA G2", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	stranger, err := pki.NewCA(pki.ECDSAP384, "somebody else's CA", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	files := pki.Files{Dir: t.TempDir()}
	if err := files.WriteCert(pki.CACertFile, next.Cert.Raw); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(files.Path(pki.CARetiredFile), pki.EncodeCert(old.Cert.Raw), 0o644); err != nil {
		t.Fatal(err)
	}
	strangerFile := filepath.Join(t.TempDir(), "hub-ca.crt")
	if err := os.WriteFile(strangerFile, pki.EncodeCert(stranger.Cert.Raw), 0o644); err != nil {
		t.Fatal(err)
	}
	pin, err := pki.FingerprintCert(old.Cert)
	if err != nil {
		t.Fatal(err)
	}

	n := nodeForEvidence(t, "")
	args, err := cli.Parse([]string{"--hub", "hub.example:4510", "--pki-dir", files.Dir,
		"--hub-fingerprint", pin, "--ca-file", strangerFile})
	if err != nil {
		t.Fatal(err)
	}
	client, _ := n.hubClient(args)
	if !pki.SameCAs(client.CAs, []*x509.Certificate{next.Cert}) {
		t.Fatalf("a pinned node trusts %s, want its ca.crt and not --ca-file", pki.Names(client.CAs))
	}

	// verify-evidence checks receipts against both.
	_, cas, err := evidenceCA(n, mustParse(t, "--pki-dir", files.Dir))
	if err != nil {
		t.Fatal(err)
	}
	if !pki.SameCAs(cas, []*x509.Certificate{next.Cert, old.Cert}) {
		t.Fatalf("verify-evidence checks against %s, want the current and the retired CA", pki.Names(cas))
	}
}

func mustParse(t *testing.T, argv ...string) *cli.Args {
	t.Helper()
	args, err := cli.Parse(argv)
	if err != nil {
		t.Fatal(err)
	}
	return args
}

// During a rotation ca.crt holds two CAs, and doctor reports each: read
// with ReadCert it would have been unreadable, now that a second block
// is an error rather than ignored, and read as one it would have hidden
// the old CA's expiry behind the new one's (DIVERGENCE 5.787).
func TestNodeDoctorReportsEachCAInABundle(t *testing.T) {
	old := pkitest.P256CA(t, "halostat enrollment CA", time.Hour)
	next, err := pki.NewCA(pki.ECDSAP384, "halostat enrollment CA G2", 1000*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	bundle := append(pki.EncodeCert(old.Cert.Raw), pki.EncodeCert(next.Cert.Raw)...)
	if err := os.WriteFile(filepath.Join(dir, pki.CACertFile), bundle, 0o644); err != nil {
		t.Fatal(err)
	}
	res := nodeCertificateCheck(mustParse(t, "--pki-dir", dir), nodeForEvidence(t, "")).Run(context.Background())
	// The detail names what needs attention: the old CA, by name, with
	// an hour left. The new one has a thousand and is not mentioned.
	if !strings.Contains(res.Detail, fmt.Sprintf("%q", "halostat enrollment CA")) {
		t.Errorf("doctor does not name the expiring CA: %s %q", res.Status, res.Detail)
	}
	if strings.Contains(res.Detail, "could not be read") {
		t.Errorf("doctor could not read a two-CA ca.crt: %q", res.Detail)
	}
	// The old CA has an hour left, inside the notice window: it is the
	// one that must not be hidden.
	if res.Status == doctor.Pass {
		t.Errorf("a CA with an hour left passed: %q", res.Detail)
	}
}

// A CA file handed to a node that has not pinned one yet is trusted only
// as far as the pin: the certificate whose fingerprint is
// `hub_fingerprint`, and nothing else in the file (finding 24 of the
// 2026-12-10 audit). The pin is what catches a file substituted in
// transit, and a substitute that kept the real CA and added the
// attacker's beside it passed it: one match was enough, and every CA in
// the file was trusted, and kept in ca.crt by the continuity rule.
//
// A retired CA on disk is no match for a node that has not pinned, so
// the stale file below must not let the stranger through either.
func TestAnUnpinnedNodeTrustsOnlyThePinnedCAInItsCAFile(t *testing.T) {
	real, err := pki.NewCA(pki.ECDSAP384, "halostat enrollment CA", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	stranger, err := pki.NewCA(pki.ECDSAP384, "somebody else's CA", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	pin, err := pki.FingerprintCert(real.Cert)
	if err != nil {
		t.Fatal(err)
	}
	files := pki.Files{Dir: t.TempDir()}
	if err := os.WriteFile(files.Path(pki.CARetiredFile), pki.EncodeCert(stranger.Cert.Raw), 0o644); err != nil {
		t.Fatal(err)
	}
	bundle := filepath.Join(t.TempDir(), "hub-ca.crt")
	both := append(pki.EncodeCert(stranger.Cert.Raw), pki.EncodeCert(real.Cert.Raw)...)
	if err := os.WriteFile(bundle, both, 0o644); err != nil {
		t.Fatal(err)
	}

	n := nodeForEvidence(t, "")
	client, _ := n.hubClient(mustParse(t, "--hub", "hub.example:4510", "--pki-dir", files.Dir,
		"--hub-fingerprint", pin, "--ca-file", bundle))
	if !pki.SameCAs(client.CAs, []*x509.Certificate{real.Cert}) {
		t.Fatalf("an unpinned node given a two-CA file trusts %s, want only the pinned CA", pki.Names(client.CAs))
	}
}

// The other half of the same check: a node that has not pinned refuses a
// CA file without the pinned CA, even when a stale ca-retired.crt in its
// pki_dir holds that CA. A retired CA is a node's history, and this node
// has none yet; counted as a match, it let a file holding only the
// stranger through.
func TestAnUnpinnedNodeIsNotVouchedForByAStaleRetiredCA(t *testing.T) {
	real, err := pki.NewCA(pki.ECDSAP384, "halostat enrollment CA", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	stranger, err := pki.NewCA(pki.ECDSAP384, "somebody else's CA", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	pin, err := pki.FingerprintCert(real.Cert)
	if err != nil {
		t.Fatal(err)
	}
	files := pki.Files{Dir: t.TempDir()}
	if err := os.WriteFile(files.Path(pki.CARetiredFile), pki.EncodeCert(real.Cert.Raw), 0o644); err != nil {
		t.Fatal(err)
	}
	strangerOnly := filepath.Join(t.TempDir(), "hub-ca.crt")
	if err := os.WriteFile(strangerOnly, pki.EncodeCert(stranger.Cert.Raw), 0o644); err != nil {
		t.Fatal(err)
	}

	r := run(t, "enroll", "--root", t.TempDir(), "--hub", "127.0.0.1:1", "--pki-dir", files.Dir,
		"--hub-fingerprint", pin, "--ca-file", strangerOnly, "--token", "x")
	if r.code == 0 || !strings.Contains(r.stderr, "has the fingerprint this node expects") {
		t.Fatalf("an unpinned node took a CA file without the pinned CA (exit %d): %s", r.code, r.stderr)
	}
}

// The node's ML-DSA-87 certificate is checked as its P-384 one is: renewed
// with it, presented on the hub's ML-DSA-87 chain, and silent in doctor
// until this row (DIVERGENCE 5.804.12). One with an hour left is named and
// does not pass. An ML-DSA-87 certificate stands in for it: the row asks
// only that it is read and its expiry reported.
func TestNodeDoctorReportsTheMLDSA87Certificate(t *testing.T) {
	pq, err := pki.NewPQCA("node1.example", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	// In node/, where a node has kept its files since 5.836, and where the
	// ML-DSA-87 pair is first written.
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "node"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "node", pki.NodePQCertFile), pki.EncodeCert(pq.Cert.Raw), 0o644); err != nil {
		t.Fatal(err)
	}
	res := nodeCertificateCheck(mustParse(t, "--pki-dir", dir), nodeForEvidence(t, "")).Run(context.Background())
	if !strings.Contains(res.Detail, "this node's ML-DSA-87 certificate") {
		t.Errorf("doctor does not name the ML-DSA-87 certificate: %s %q", res.Status, res.Detail)
	}
	if strings.Contains(res.Detail, "could not be read") {
		t.Errorf("doctor could not read the ML-DSA-87 certificate: %q", res.Detail)
	}
	if res.Status == doctor.Pass {
		t.Errorf("an ML-DSA-87 certificate with an hour left passed: %q", res.Detail)
	}
}
