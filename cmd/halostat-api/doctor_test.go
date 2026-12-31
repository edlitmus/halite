package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/cli"
	"github.com/halostat/halostat/internal/config"
	"github.com/halostat/halostat/internal/doctor"
	"github.com/halostat/halostat/internal/pki"
	"github.com/halostat/halostat/internal/redact"
)

// writeAPICert puts a parseable certificate with an exact validity window
// on disk. Self-signed, because this check parses and does not verify.
func writeAPICert(t *testing.T, path, cn string, notBefore, notAfter time.Time) {
	t.Helper()
	writeAPICertAs(t, path, cn, notBefore, notAfter, false)
}

// writeAPICA is writeAPICert for ca.crt, which is read as CAs and so must
// hold one: a self-signed leaf there was accepted while the file was read
// as a single certificate, and is reported as not a CA now that it is read
// as a bundle (DIVERGENCE 5.787). No hub writes a leaf there.
func writeAPICA(t *testing.T, path, cn string, notBefore, notAfter time.Time) {
	t.Helper()
	writeAPICertAs(t, path, cn, notBefore, notAfter, true)
}

func writeAPICertAs(t *testing.T, path, cn string, notBefore, notAfter time.Time, isCA bool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
	}
	if isCA {
		tmpl.BasicConstraintsValid, tmpl.IsCA = true, true
		tmpl.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(
		&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestDoctorCoversTheThreeCertificatesThisServiceHolds. The API had no
// `doctor`, so nothing checked any of the three certificates it depends
// on: the one it presents to callers, the operator certificate it
// presents to the hub, and the CA it verifies the hub with. The hub's own
// `doctor` could not close the gap -- they are named in `api.yaml`, which
// is another service's configuration. DIVERGENCE 5.160.
func TestDoctorCoversTheThreeCertificatesThisServiceHolds(t *testing.T) {
	now := time.Now()
	root := t.TempDir()
	pkiDir := filepath.Join(root, "pki")
	if err := os.MkdirAll(filepath.Join(pkiDir, "hub"), 0o755); err != nil {
		t.Fatal(err)
	}
	serving := filepath.Join(root, "api.crt")
	writeAPICert(t, serving, "api.example", now.Add(-time.Hour), now.Add(700*24*time.Hour))
	writeAPICA(t, filepath.Join(pkiDir, "hub", pki.CACertFile), "halostat enrollment CA",
		now.Add(-time.Hour), now.Add(3600*24*time.Hour))
	operatorCert := filepath.Join(pkiDir, "hub", pki.OperatorCertFile("api"))
	writeAPICert(t, operatorCert, "api", now.Add(-time.Hour), now.Add(80*24*time.Hour))
	if err := os.WriteFile(filepath.Join(root, "api.yaml"),
		[]byte("tls_cert: "+serving+"\nhub: 127.0.0.1:4599\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// All three healthy first, because a passing check lists everything it
	// looked at -- which is the only place the *coverage* is visible. A
	// failing one lists only what is wrong.
	out, errb, _ := run(t, "doctor", "--root", root, "--pki-dir", pkiDir)
	all := out + errb
	for _, want := range []string{
		"the certificate this service presents",
		"the operator certificate for api",
		"the hub's CA",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("doctor does not cover %q:\n%s", want, all)
		}
	}

	// Now the failure this whole exercise started from: the operator
	// certificate expired six hours ago and the service still looks fine
	// from the outside.
	writeAPICert(t, operatorCert, "api", now.Add(-31*24*time.Hour), now.Add(-6*time.Hour))
	out, errb, code := run(t, "doctor", "--root", root, "--pki-dir", pkiDir)
	all = out + errb
	if code == 0 {
		t.Errorf("an expired operator certificate exited 0:\n%s", all)
	}
	if !strings.Contains(all, "the operator certificate for api expired") {
		t.Errorf("the expiry is not reported:\n%s", all)
	}
	// The remedy has to name the command that reissues an operator's.
	if !strings.Contains(all, "keys operator create") {
		t.Errorf("no remedy for an operator certificate:\n%s", all)
	}
}

// TestDoctorReportsEveryCheckRatherThanExitingOnTheFirst. `hubClient`
// called `cli.Fatalf`, which is right for `serve` and wrong here: with no
// operator certificate on disk the connectivity probe killed the whole
// run, so an operator asking what was wrong was told one thing and left
// guessing about the rest. DIVERGENCE 5.160.
func TestDoctorReportsEveryCheckRatherThanExitingOnTheFirst(t *testing.T) {
	root := t.TempDir()
	pkiDir := filepath.Join(root, "pki")
	if err := os.MkdirAll(filepath.Join(pkiDir, "hub"), 0o755); err != nil {
		t.Fatal(err)
	}
	// No operator certificate and no CA at all, and a hub that is not
	// listening: the state where exiting early hides the most.
	if err := os.WriteFile(filepath.Join(root, "api.yaml"),
		[]byte("hub: 127.0.0.1:4599\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	out, errb, code := run(t, "doctor", "--root", root, "--pki-dir", pkiDir)
	all := out + errb
	if code == 0 {
		t.Errorf("a service with no key material exited 0:\n%s", all)
	}
	// Every check ran, including the ones after the one that failed.
	for _, want := range []string{
		"configuration validity",
		"certificate validity and expiry",
		"connectivity",
		"FIPS mode consistency",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("doctor stopped before %q:\n%s", want, all)
		}
	}
	// And it says which certificate is missing rather than only that
	// something is.
	if !strings.Contains(all, "cannot authenticate to the hub") {
		t.Errorf("the absent operator certificate is not named:\n%s", all)
	}
	// The connectivity remedy must not send an API operator to the
	// node's command.
	if strings.Contains(all, "`halostat-node doctor` checks the certificate") {
		t.Errorf("the connectivity remedy names the wrong command:\n%s", all)
	}
}

// TestDoctorRendersJSONForAState. SPEC 26.4's argument for one command is
// that a state can read it, so the structured form has to carry the same
// answer as the text.
func TestDoctorRendersJSONForAState(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "api.yaml"), []byte("hub: 127.0.0.1:4599\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out, _, _ := run(t, "doctor", "--root", root, "--out", "json")
	for _, want := range []string{`"role":"api"`, `"checks"`, `"worst"`, `"counts"`} {
		if !strings.Contains(out, want) {
			t.Errorf("--out json has no %s:\n%s", want, out)
		}
	}
}

// The report is scrubbed of the configured secrets, both ways it prints.
//
// The hub's and the node's doctors scrub what they print; this one did
// not. No check here was found to print a secret, so the finding is
// injected: a check whose detail quotes the bind password, which is the
// shape the hub's pillar check leaked in (DIVERGENCE 5.110). The secret
// comes from a real api.yaml, through the same seeding runDoctor uses,
// so a seeding that missed it fails here too. DIVERGENCE 5.223.
func TestTheAPIDoctorScrubsBothOutputPaths(t *testing.T) {
	const secret = "doctor-bind-pw-7e21"
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "api.yaml"),
		[]byte("ldap_bind_password: "+secret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(config.API, config.LoadOptions{Root: root, AllowMissing: true})
	if err != nil {
		t.Fatal(err)
	}
	secrets := doctorSecrets(cfg)
	report := doctor.Report{
		Role: doctor.RoleAPI,
		Results: []doctor.Result{{
			Name:   "directory",
			Status: doctor.Fail,
			Detail: "bind as cn=svc with " + secret + " was refused",
		}},
	}
	for _, format := range []cli.Format{cli.Nested, cli.JSON} {
		var out strings.Builder
		if err := writeDoctor(&out, report, format, root, secrets); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(out.String(), secret) {
			t.Errorf("%v output carries the secret:\n%s", format, out.String())
		}
		if !strings.Contains(out.String(), "directory") || !strings.Contains(out.String(), redact.Placeholder) {
			t.Errorf("%v output lost the report, or nothing was replaced:\n%s", format, out.String())
		}
	}
}

// TestAnExpiringServingCertificateIsSentToItsOwnCA. The remedy for an
// expiring certificate was one sentence for every certificate -- renew a
// node with `halostat-node renew`, reissue an operator with `keys operator
// create` -- and the certificate a lab API warned about was its serving
// pair, which comes from the site's HTTPS PKI and which no halostat command
// issues (handbook chapter 32, step 3). Neither command renews it. Issue
// 813.
//
// Through the program's own dispatch, so the kind the API's check gives
// `tls_cert` is what is held, and not only the sentence the doctor
// package keeps for that kind.
func TestAnExpiringServingCertificateIsSentToItsOwnCA(t *testing.T) {
	now := time.Now()
	root := t.TempDir()
	pkiDir := filepath.Join(root, "pki")
	if err := os.MkdirAll(filepath.Join(pkiDir, "hub"), 0o755); err != nil {
		t.Fatal(err)
	}
	serving := filepath.Join(root, "api.crt")
	writeAPICert(t, serving, "api.example", now.Add(-24*time.Hour), now.Add(29*24*time.Hour))
	writeAPICA(t, filepath.Join(pkiDir, "hub", pki.CACertFile), "halostat enrollment CA",
		now.Add(-time.Hour), now.Add(3600*24*time.Hour))
	writeAPICert(t, filepath.Join(pkiDir, "hub", pki.OperatorCertFile("api")), "api",
		now.Add(-time.Hour), now.Add(80*24*time.Hour))
	if err := os.WriteFile(filepath.Join(root, "api.yaml"),
		[]byte("tls_cert: "+serving+"\nhub: 127.0.0.1:4599\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	out, errb, _ := run(t, "doctor", "--root", root, "--pki-dir", pkiDir)
	all := certificateRow(out + errb)
	if !strings.Contains(all, "the certificate this service presents expires in") {
		t.Fatalf("the serving certificate's expiry is not what the check warned about:\n%s", out+errb)
	}
	for _, want := range []string{"the CA that issued it", "no restart"} {
		if !strings.Contains(all, want) {
			t.Errorf("the remedy does not say %q:\n%s", want, all)
		}
	}
	// Neither of these renews a serving certificate, and the operator
	// certificate beside it is healthy, so neither belongs here.
	for _, wrong := range []string{"halostat-node renew", "keys operator create"} {
		if strings.Contains(all, wrong) {
			t.Errorf("the remedy for the API's serving certificate names `%s`:\n%s", wrong, all)
		}
	}
}

// Two CAs that share a common name are each checked (issue 1067). `begin`
// names a CA by its UTC date, so a second rotation begun on one day makes a
// CA named as the one it rotates from, and ca.crt holds both. Keyed by the
// name alone, the later row overwrote the earlier: with the CA about to
// expire written first, the report passed and never named it. 5.835 had
// recorded the hole and judged that a rotation could not reach it.
func TestTwoCAsWithOneNameAreEachChecked(t *testing.T) {
	now := time.Now()
	root := t.TempDir()
	hubDir := filepath.Join(root, "pki", "hub")
	if err := os.MkdirAll(hubDir, 0o755); err != nil {
		t.Fatal(err)
	}
	const name = "halostat enrollment CA 2026-12-15"
	soon, err := pki.NewCA(pki.ECDSAP384, name, 4*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	later, err := pki.NewCA(pki.ECDSAP384, name, 3600*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	// The expiring one first: the order in which the old code lost it.
	if err := os.WriteFile(filepath.Join(hubDir, pki.CACertFile),
		pki.EncodeCerts([]*x509.Certificate{soon.Cert, later.Cert}), 0o644); err != nil {
		t.Fatal(err)
	}
	serving := filepath.Join(root, "api.crt")
	writeAPICert(t, serving, "api.example", now.Add(-time.Hour), now.Add(3000*24*time.Hour))
	writeAPICert(t, filepath.Join(hubDir, pki.OperatorCertFile("api")), "api",
		now.Add(-time.Hour), now.Add(3000*24*time.Hour))
	if err := os.WriteFile(filepath.Join(root, "api.yaml"),
		[]byte("tls_cert: "+serving+"\nhub: 127.0.0.1:4599\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	out, errb, _ := run(t, "doctor", "--root", root, "--pki-dir", filepath.Join(root, "pki"))
	row := certificateRow(out + errb)
	if !strings.HasPrefix(strings.TrimSpace(row), "warn") || !strings.Contains(row, "expires in") {
		t.Errorf("a CA four days from expiry, beside one of the same name, did not warn:\n%s", row)
	}
	soonFP := pki.Names([]*x509.Certificate{soon.Cert})
	if !strings.Contains(row, soonFP) {
		t.Errorf("the warning does not name the expiring CA by its fingerprint (%s):\n%s", soonFP, row)
	}
}

// certificateRow is the certificate check's row of a text report, detail
// and remedy, and nothing after it. The connectivity row beneath it names
// `keys operator create` for a reason of its own -- the fixture holds no
// operator key -- and a test reading the whole report would be holding
// that row's remedy rather than this one's.
func certificateRow(report string) string {
	var row []string
	inside := false
	for _, line := range strings.Split(report, "\n") {
		words := strings.Fields(line)
		starts := len(words) > 0 && (words[0] == "pass" || words[0] == "warn" ||
			words[0] == "fail" || words[0] == "skip")
		switch {
		case starts && strings.Contains(line, "certificate validity and expiry"):
			inside = true
		case starts:
			inside = false
		}
		if inside {
			row = append(row, line)
		}
	}
	return strings.Join(row, "\n")
}

// The ML-DSA-87 serving certificate in `tls_cert_mldsa87` is checked as
// the P-384 one is: it is served to every client under tlsauth=pq, and
// one expired refuses them all while the P-384 one beside it looks well
// (DIVERGENCE 5.804.7). The P-384 one is healthy here, so a warning is
// this one's.
func TestDoctorCoversTheMLDSA87ServingCertificate(t *testing.T) {
	now := time.Now()
	root := t.TempDir()
	pkiDir := filepath.Join(root, "pki")
	if err := os.MkdirAll(filepath.Join(pkiDir, "hub"), 0o755); err != nil {
		t.Fatal(err)
	}
	serving, servingPQ := filepath.Join(root, "api.crt"), filepath.Join(root, "api-mldsa87.crt")
	writeAPICert(t, serving, "api.example", now.Add(-24*time.Hour), now.Add(300*24*time.Hour))
	writeAPICert(t, servingPQ, "api.example", now.Add(-24*time.Hour), now.Add(29*24*time.Hour))
	writeAPICA(t, filepath.Join(pkiDir, "hub", pki.CACertFile), "halostat enrollment CA",
		now.Add(-time.Hour), now.Add(3600*24*time.Hour))
	writeAPICert(t, filepath.Join(pkiDir, "hub", pki.OperatorCertFile("api")), "api",
		now.Add(-time.Hour), now.Add(80*24*time.Hour))
	if err := os.WriteFile(filepath.Join(root, "api.yaml"),
		[]byte("tls_cert: "+serving+"\ntls_cert_mldsa87: "+servingPQ+"\nhub: 127.0.0.1:4599\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	out, errb, _ := run(t, "doctor", "--root", root, "--pki-dir", pkiDir)
	if all := certificateRow(out + errb); !strings.Contains(all, "the ML-DSA-87 certificate this service presents expires in") {
		t.Fatalf("the ML-DSA-87 serving certificate's expiry was not warned about:\n%s", out+errb)
	}
}

// `doctor` watches the ML-DSA-87 operator certificate the API presents to
// the hub, beside the P-384 one: it expires on its own (DIVERGENCE 5.804.8).
func TestDoctorCoversTheAPIsMLDSA87OperatorCertificate(t *testing.T) {
	now := time.Now()
	root := t.TempDir()
	pkiDir := filepath.Join(root, "pki")
	if err := os.MkdirAll(filepath.Join(pkiDir, "hub"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeAPICA(t, filepath.Join(pkiDir, "hub", pki.CACertFile), "halostat enrollment CA",
		now.Add(-time.Hour), now.Add(3600*24*time.Hour))
	writeAPICert(t, filepath.Join(pkiDir, "hub", pki.OperatorCertFile("api")), "api",
		now.Add(-time.Hour), now.Add(80*24*time.Hour))
	writeAPICert(t, filepath.Join(pkiDir, "hub", pki.OperatorPQBase(pki.OperatorPrefix+"api")+".crt"), "api",
		now.Add(-time.Hour), now.Add(2*24*time.Hour))
	if err := os.WriteFile(filepath.Join(root, "api.yaml"), []byte("hub: 127.0.0.1:4599\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	out, errb, _ := run(t, "doctor", "--root", root, "--pki-dir", pkiDir)
	if all := certificateRow(out + errb); !strings.Contains(all, "the ML-DSA-87 operator certificate for api expires in") {
		t.Fatalf("the ML-DSA-87 operator certificate's expiry was not warned about:\n%s", out+errb)
	}
}
