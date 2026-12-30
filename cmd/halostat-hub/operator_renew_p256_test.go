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
	"github.com/halostat/halostat/internal/pki/pkitest"
)

// An operator a 0.2.0 hub made has a P-256 key. `keys operator renew`
// keeps the key, so on such a pair it certified the P-256 key again,
// labelled it "the P-384 certificate", and left a certificate the hub
// refuses once GODEBUG=tlsauth=all comes out (found by the 0.2.0 upgrade
// run in the lab, 2026-12-24). It must refuse instead, point at
// `keys operator create`, which makes a new P-384 pair, and write nothing.
func TestOperatorRenewRefusesAP256KeyAndWritesNothing(t *testing.T) {
	root := t.TempDir()
	pkiDir := filepath.Join(root, "pki")
	files := pki.RoleFiles(pkiDir, pki.RoleHub)
	ca := pkitest.CreateP256CA(t, files, "0.2.0 CA", 10*365*24*time.Hour)
	config := filepath.Join(root, "hub.yaml")
	body := fmt.Sprintf("pki_dir: %s\nstate_dir: %s\ncache_dir: %s\n",
		pkiDir, filepath.Join(root, "state"), filepath.Join(root, "cache"))
	if err := os.WriteFile(config, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}

	// The pair as 0.2.0 left it: a P-256 key, 30 days, so always due.
	key := pkitest.P256Key(t)
	der, err := ca.IssueOperator(key, "ed", 30*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM, err := pki.EncodeKey(key)
	if err != nil {
		t.Fatal(err)
	}
	base := files.Path(pki.OperatorPrefix + "ed")
	if err := os.WriteFile(base+".crt", pki.EncodeCert(der), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(base+".key", keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(base + ".crt")
	if err != nil {
		t.Fatal(err)
	}

	res := run(t, "keys", "operator", "renew", "ed", "--config", config)

	if res.code == 0 || !strings.Contains(res.stderr, "P-256") || !strings.Contains(res.stderr, "keys operator create ed") {
		t.Errorf("renew on a P-256 operator key: exit %d, want a refusal naming P-256 and `keys operator create ed`\nstdout: %s\nstderr: %s",
			res.code, res.stdout, res.stderr)
	}
	after, err := os.ReadFile(base + ".crt")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Error("renew rewrote the P-256 operator's certificate; it must write nothing")
	}
	if _, err := os.Stat(pki.OperatorPQBase(base) + ".crt"); err == nil {
		t.Error("renew wrote an ML-DSA-87 half beside a pair it refused")
	}
}
