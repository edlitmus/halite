package main

import (
	"crypto/x509"
	"path/filepath"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/pki"
)

// writePQPair puts an ML-DSA-87 pair for web1.example in files, issued
// by ca.
func writePQPair(t *testing.T, files pki.Files, ca *pki.CA) {
	t.Helper()
	key, err := pki.GeneratePQKey()
	if err != nil {
		t.Fatal(err)
	}
	csrDER, err := pki.NewNodeCSR(key, "web1.example")
	if err != nil {
		t.Fatal(err)
	}
	csr, _ := x509.ParseCertificateRequest(csrDER)
	der, err := ca.IssueNodePQ(csr, "web1.example", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := files.WriteKey(pki.NodePQKeyFile, key); err != nil {
		t.Fatal(err)
	}
	if err := files.WriteCert(pki.NodePQCertFile, der); err != nil {
		t.Fatal(err)
	}
}

// The node loads its ML-DSA-87 pair beside the P-384 one, skips one that
// does not go together rather than refusing to start, and `enroll` removes
// the pair: the hub ends the ML-DSA-87 certificate when it issues a node
// another, and a pair kept would be presented, revoked, wherever the hub
// shows its ML-DSA-87 chain (issue 1209, DIVERGENCE 5.804.5).
func TestANodeLoadsItsPQPairAndEnrollingAgainRemovesIt(t *testing.T) {
	l := newEnrollLab(t)
	if got := l.enroll(t); got.code != 2 {
		t.Fatalf("first enroll: exit %d\n%s%s", got.code, got.stdout, got.stderr)
	}
	if _, err := l.auth.Accept(l.nodeID); err != nil {
		t.Fatal(err)
	}
	if got := l.enroll(t); got.code != 0 {
		t.Fatalf("collecting the certificate: exit %d\n%s%s", got.code, got.stdout, got.stderr)
	}
	pqCA, err := pki.NewPQCA("halostat enrollment CA (ML-DSA-87)", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	writePQPair(t, l.files, pqCA)

	n := nodeForEvidence(t, "")
	args := mustParse(t, "--hub", l.hub, "--pki-dir", filepath.Dir(l.files.Dir))
	if client, _ := n.hubClient(args); client.PQCert == nil {
		t.Fatal("the node did not load the ML-DSA-87 pair in its pki_dir")
	}

	// A certificate that is not the key's: the node carries on with P-384.
	key, _ := pki.GeneratePQKey()
	csrDER, _ := pki.NewNodeCSR(key, "web1.example")
	csr, _ := x509.ParseCertificateRequest(csrDER)
	other, err := pqCA.IssueNodePQ(csr, "web1.example", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.files.WriteCert(pki.NodePQCertFile, other); err != nil {
		t.Fatal(err)
	}
	client, _ := n.hubClient(args)
	if client.PQCert != nil || client.Cert == nil {
		t.Fatalf("with a mismatched ML-DSA-87 pair the node holds P-384 %v and ML-DSA-87 %v, want only P-384",
			client.Cert != nil, client.PQCert != nil)
	}

	// Enrolled again: the pair goes.
	if err := l.auth.Store.Delete(l.nodeID); err != nil {
		t.Fatal(err)
	}
	if got := l.enroll(t, "--force"); got.code != 2 {
		t.Fatalf("enroll --force: exit %d\n%s%s", got.code, got.stdout, got.stderr)
	}
	if _, err := l.auth.Accept(l.nodeID); err != nil {
		t.Fatal(err)
	}
	if got := l.enroll(t); got.code != 0 {
		t.Fatalf("collecting the new certificate: exit %d\n%s%s", got.code, got.stdout, got.stderr)
	}
	if l.files.Exists(pki.NodePQCertFile) || l.files.Exists(pki.NodePQKeyFile) {
		t.Error("enrolling again left the ML-DSA-87 pair the hub has ended")
	}
}
