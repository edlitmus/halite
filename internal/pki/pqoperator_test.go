package pki

import (
	"crypto/x509"
	"os"
	"slices"
	"testing"
	"time"
)

// An operator's ML-DSA-87 certificate comes only from the ML-DSA-87 CA,
// only for an ML-DSA-87 key, and names the same operator as the P-384 one:
// the same CN, so the same RBAC principal, and the operator URI, so the
// hub reads it as an operator and never as a node (DIVERGENCE 5.804.6).
func TestAnOperatorsPQCertificateNamesTheSameOperatorUnderThePQCA(t *testing.T) {
	ec, err := NewCA(ECDSAP384, "halostat enrollment CA", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	pq, err := NewPQCA("halostat enrollment CA (ML-DSA-87)", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	pqKey, _ := GeneratePQKey()
	ecKey, _ := GenerateKey(ECDSAP384)

	if _, err := ec.IssueOperatorPQ(pqKey, "ed", time.Hour); err == nil {
		t.Error("the P-384 CA issued an operator's ML-DSA-87 certificate")
	}
	if _, err := pq.IssueOperatorPQ(ecKey, "ed", time.Hour); err == nil {
		t.Error("the ML-DSA-87 CA certified a P-384 operator key")
	}

	der, err := pq.IssueOperatorPQ(pqKey, "ed", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	if name, err := OperatorFromCert(cert); err != nil || name != "ed" {
		t.Errorf("the certificate names operator %q: %v", name, err)
	}
	if cert.Subject.CommonName != "ed" {
		t.Errorf("the certificate's CN is %q; RBAC reads cert:CN=ed", cert.Subject.CommonName)
	}
	if !slices.Equal(cert.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}) {
		t.Errorf("the certificate's EKU is %v, want client authentication only", cert.ExtKeyUsage)
	}
	if err := cert.CheckSignatureFrom(pq.Cert); err != nil {
		t.Errorf("the ML-DSA-87 CA did not sign it: %v", err)
	}
}

// The pair is kept as operator-<name>-mldsa87.{crt,key}, and OperatorNames
// -- which `run` picks a default from and `doctor` checks -- does not read
// it as an operator called <name>-mldsa87.
func TestOperatorNamesSkipsTheMLDSA87Pair(t *testing.T) {
	f := Files{Dir: t.TempDir()}
	for _, name := range []string{
		OperatorCertFile("ed"),
		OperatorPQBase(OperatorPrefix+"ed") + ".crt",
		OperatorCertFile("web.example"),
	} {
		if err := os.WriteFile(f.Path(name), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if got := f.OperatorNames(); !slices.Equal(got, []string{"ed", "web.example"}) {
		t.Errorf("OperatorNames = %v, want [ed web.example]", got)
	}
}
