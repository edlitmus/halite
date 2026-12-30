package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/cli"
	"github.com/halostat/halostat/internal/doctor"
	"github.com/halostat/halostat/internal/fileperm"
	"github.com/halostat/halostat/internal/pki"
)

// `keys operator create` on a hub that has its ML-DSA-87 CA writes an
// ML-DSA-87 pair beside the P-384 one, by the same name, and replaces both
// on a reissue; `run`'s client presents it and trusts that CA; a name that
// would read as the pair is refused (DIVERGENCE 5.804.6).
func TestOperatorCreateIssuesAnMLDSA87PairTheClientUses(t *testing.T) {
	root := t.TempDir()
	pkiDir := filepath.Join(root, "pki")
	files := pki.RoleFiles(pkiDir, pki.RoleHub)
	if _, err := files.CreateCA(pki.ECDSAP384, "test CA", 10*365*24*time.Hour); err != nil {
		t.Fatal(err)
	}
	pqCA, _, err := files.EnsurePQCA("test CA (ML-DSA-87)", 10*365*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(root, "hub.yaml")
	body := fmt.Sprintf("pki_dir: %s\nstate_dir: %s\ncache_dir: %s\n",
		pkiDir, filepath.Join(root, "state"), filepath.Join(root, "cache"))
	if err := os.WriteFile(config, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	create := func(name string) result {
		t.Helper()
		return run(t, "keys", "operator", "create", name, "--config", config)
	}

	// First, while nothing is at that name: the refusal is the name's own.
	if res := create("ed" + pki.PQSuffix); res.code == 0 || !strings.Contains(res.stderr, "may not end in") {
		t.Errorf("an operator named like the pair: exit %d: %s", res.code, res.stderr)
	}
	if res := create("ed"); res.code != 0 {
		t.Fatalf("operator create: exit %d: %s", res.code, res.stderr)
	}
	pqBase := pki.OperatorPQBase(files.Path(pki.OperatorPrefix + "ed"))
	pqCert := func() string {
		t.Helper()
		cert, err := files.ReadCert(filepath.Base(pqBase) + ".crt")
		if err != nil {
			t.Fatalf("the ML-DSA-87 certificate: %v", err)
		}
		if err := cert.CheckSignatureFrom(pqCA.Cert); err != nil {
			t.Errorf("the ML-DSA-87 CA did not sign the operator's certificate: %v", err)
		}
		if name, err := pki.OperatorFromCert(cert); err != nil || name != "ed" {
			t.Errorf("the ML-DSA-87 certificate names operator %q: %v", name, err)
		}
		return pki.SerialString(cert)
	}
	first := pqCert()
	// fileperm.Others rather than the mode bits: on Windows the mode is the
	// read-only attribute and says nothing about who can read the key.
	if others, err := fileperm.Others(pqBase + ".key"); err != nil || len(others) > 0 {
		t.Errorf("the ML-DSA-87 key is readable beyond its owner: %v %v", others, err)
	}

	args, err := cli.Parse([]string{"run", "--config", config, "--as", "ed"})
	if err != nil {
		t.Fatal(err)
	}
	client := operatorClient(args)
	if client.PQCert == nil {
		t.Error("run's client does not hold the operator's ML-DSA-87 pair")
	}
	if !client.CAs.TrustsMLDSA87() {
		t.Error("run's client does not trust the ML-DSA-87 CA, so it is never shown that chain")
	}
	if got := files.OperatorNames(); len(got) != 1 || got[0] != "ed" {
		t.Errorf("OperatorNames = %v after one create; the ML-DSA-87 pair reads as an operator", got)
	}

	// A reissue replaces both.
	if res := create("ed"); res.code != 0 {
		t.Fatalf("operator reissue: exit %d: %s", res.code, res.stderr)
	}
	if pqCert() == first {
		t.Error("a reissue left the ML-DSA-87 certificate as it was")
	}

	// --out where only the ML-DSA-87 name holds something that is not this
	// operator's: refused, as the P-384 name is (5.745), and left alone.
	out := filepath.Join(t.TempDir(), "x")
	planted := pki.EncodeCert(pqCA.Cert.Raw)
	if err := os.WriteFile(pki.OperatorPQBase(out)+".crt", planted, 0o644); err != nil {
		t.Fatal(err)
	}
	if res := run(t, "keys", "operator", "create", "ed", "--config", config, "--out", out); res.code == 0 {
		t.Error("operator create replaced a CA certificate at the ML-DSA-87 name")
	}
	if got, _ := os.ReadFile(pki.OperatorPQBase(out) + ".crt"); string(got) != string(planted) {
		t.Error("the certificate at the ML-DSA-87 name was changed")
	}
	if _, err := os.Stat(out + ".crt"); err == nil {
		t.Error("a refused create wrote the P-384 pair anyway")
	}
}

// `doctor` watches an operator's ML-DSA-87 certificate as it does the
// P-384 one: the two are separate files, and the one nobody checks is the
// one that expires unseen (5.159, 5.804.6).
func TestDoctorCoversAnOperatorsMLDSA87Certificate(t *testing.T) {
	now := time.Now()
	dir := t.TempDir()
	writeCert(t, dir, pki.HubCertFile, "halostat hub", now.Add(-time.Hour), now.Add(59*24*time.Hour))
	writeCert(t, dir, pki.CACertFile, "halostat enrollment CA", now.Add(-time.Hour), now.Add(3600*24*time.Hour))
	writeCert(t, dir, pki.OperatorCertFile("ed"), "ed", now.Add(-time.Hour), now.Add(29*24*time.Hour))
	writeCert(t, dir, pki.OperatorPQBase(pki.OperatorPrefix+"ed")+".crt", "ed", now.Add(-31*24*time.Hour), now.Add(-6*time.Hour))

	res := hubDoctorCerts(t, dir, "")
	if res.Status != doctor.Fail || !strings.Contains(res.Detail, "operator ed (ML-DSA-87)") {
		t.Errorf("an expired ML-DSA-87 operator certificate: %s: %s", res.Status, res.Detail)
	}
}
