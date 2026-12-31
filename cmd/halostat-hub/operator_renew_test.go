package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/pki"
)

// `keys operator renew` renews both halves of an operator's pair when
// either is due, keeping each key; does nothing when neither is; gives an
// operator with no ML-DSA-87 half one; and refuses a key that does not
// match its certificate (issue 1243, DIVERGENCE 5.804.15).
func TestOperatorRenewRenewsBothHalvesWhenDueAndKeepsTheKeys(t *testing.T) {
	root := t.TempDir()
	pkiDir := filepath.Join(root, "pki")
	files := pki.RoleFiles(pkiDir, pki.RoleHub)
	ca, err := files.CreateCA(pki.ECDSAP384, "test CA", 10*365*24*time.Hour)
	if err != nil {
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
	base := files.Path(pki.OperatorPrefix + "ed")
	pqBase := pki.OperatorPQBase(base)
	read := func(path string) []byte {
		t.Helper()
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	expiry := func(path string, signer *pki.CA) time.Time {
		t.Helper()
		cert, err := pki.DecodeCert(read(path))
		if err != nil {
			t.Fatal(err)
		}
		if err := cert.CheckSignatureFrom(signer.Cert); err != nil {
			t.Errorf("%s is not signed by its CA: %v", path, err)
		}
		if name, err := pki.OperatorFromCert(cert); err != nil || name != "ed" {
			t.Errorf("%s names operator %q: %v", path, name, err)
		}
		return cert.NotAfter
	}
	renew := func(extra ...string) result {
		t.Helper()
		return run(t, append([]string{"keys", "operator", "renew", "ed", "--config", config}, extra...)...)
	}

	if res := renew(); res.code == 0 || !strings.Contains(res.stderr, "keys operator create ed") {
		t.Errorf("renewing an operator with no pair: exit %d: %s", res.code, res.stderr)
	}
	if res := run(t, "keys", "operator", "create", "ed", "--config", config, "--lifetime", "48h"); res.code != 0 {
		t.Fatalf("create: exit %d: %s", res.code, res.stderr)
	}
	key, pqKey := read(base+".key"), read(pqBase+".key")

	// 48h left, inside the default 720h: both halves are renewed.
	res := renew()
	if res.code != 0 {
		t.Fatalf("renew: exit %d: %s", res.code, res.stderr)
	}
	want := time.Now().Add(2160 * time.Hour)
	for path, signer := range map[string]*pki.CA{base + ".crt": ca, pqBase + ".crt": pqCA} {
		if got := expiry(path, signer); got.Before(want.Add(-time.Hour)) || got.After(want.Add(time.Hour)) {
			t.Errorf("%s expires %s after renewal, want about %s\n%s", path, got, want, res.stdout)
		}
	}
	if !bytes.Equal(read(base+".key"), key) || !bytes.Equal(read(pqBase+".key"), pqKey) {
		t.Error("renew replaced a key; it must keep both")
	}

	// Nothing due: nothing written.
	before := read(base + ".crt")
	// The verdict is its own last line, and each half is on a line of its
	// own under the same ten-column label as the renewed case: the first
	// run on a live hub printed the verdict on the P-384 line, one column
	// short of the ML-DSA-87 line under it.
	quiet := renew()
	wantStart := "operator  ed\ncurrent   " + base + ".crt, expires "
	if quiet.code != 0 || !strings.HasPrefix(quiet.stdout, wantStart) ||
		!strings.Contains(quiet.stdout, "\ncurrent   "+pqBase+".crt, expires ") ||
		!strings.HasSuffix(quiet.stdout, "\nnothing to renew\n") {
		t.Errorf("renew with nothing due: exit %d, want it to start %q, list the ML-DSA-87 half, and end with the verdict:\n%s%s", quiet.code, wantStart, quiet.stdout, quiet.stderr)
	}
	if !bytes.Equal(read(base+".crt"), before) {
		t.Error("renew rewrote a certificate that was not due")
	}

	// No ML-DSA-87 half, on a hub with the CA: one is issued, with a key.
	for _, ext := range []string{".crt", ".key"} {
		if err := os.Remove(pqBase + ext); err != nil {
			t.Fatal(err)
		}
	}
	if res := renew(); res.code != 0 || !strings.Contains(res.stdout, "no ML-DSA-87 certificate") {
		t.Errorf("renew with no ML-DSA-87 half: exit %d: %s%s", res.code, res.stdout, res.stderr)
	}
	expiry(pqBase+".crt", pqCA)

	// A key that does not match its certificate is not certified.
	other := read(pqBase + ".key")
	if err := os.WriteFile(base+".key", other, 0o600); err != nil {
		t.Fatal(err)
	}
	before = read(base + ".crt")
	if res := renew(); res.code == 0 || !strings.Contains(res.stderr, "does not match") {
		t.Errorf("renew over a mismatched key: exit %d: %s", res.code, res.stderr)
	}
	if !bytes.Equal(read(base+".crt"), before) {
		t.Error("a refused renewal wrote a certificate")
	}
}
