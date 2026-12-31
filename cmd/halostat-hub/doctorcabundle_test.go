package main

import (
	"crypto/x509"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/doctor"
	"github.com/halostat/halostat/internal/pki"
)

// rotationBundle writes what `keys rotate-ca begin` leaves in ca.crt: the
// old CA and the new one, from real CAs, with the lifetimes a test asks for.
func rotationBundle(t *testing.T, dir string, oldLife, newLife time.Duration) {
	t.Helper()
	oldCA, err := pki.NewCA(pki.ECDSAP384, "halostat enrollment CA", oldLife)
	if err != nil {
		t.Fatal(err)
	}
	newCA, err := pki.NewCA(pki.ECDSAP384, "halostat enrollment CA 2026-12-13", newLife)
	if err != nil {
		t.Fatal(err)
	}
	bundle := pki.EncodeCerts([]*x509.Certificate{oldCA.Cert, newCA.Cert})
	if err := os.WriteFile(filepath.Join(dir, pki.CACertFile), bundle, 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestTheCertificateCheckReadsACABundleDuringARotation. Between `keys
// rotate-ca begin` and `finish` ca.crt holds two CAs, and the check read it
// as one certificate and failed with "more than one PEM block where one
// certificate was expected", then gave the no-rotation remedy (#997 item
// 2). The node's and the API's checks already read the bundle.
func TestTheCertificateCheckReadsACABundleDuringARotation(t *testing.T) {
	now := time.Now()
	year := 365 * 24 * time.Hour
	cases := []struct {
		name     string
		oldLife  time.Duration
		newLife  time.Duration
		status   doctor.Status
		contains string
	}{
		{"both healthy", 5 * year, 10 * year, doctor.Pass, "halostat enrollment CA 2026-12-13"},
		{"the new CA is near expiry", 5 * year, 10 * 24 * time.Hour, doctor.Warn, "halostat enrollment CA 2026-12-13"},
		{"the old CA is near expiry", 10 * 24 * time.Hour, 10 * year, doctor.Warn, "expires in"},
		{"the old CA has expired", -time.Hour, 10 * year, doctor.Fail, "expired"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			writeCert(t, dir, pki.HubCertFile, "halostat hub", now.Add(-time.Hour), now.Add(59*24*time.Hour))
			rotationBundle(t, dir, tc.oldLife, tc.newLife)

			res := hubDoctorCerts(t, dir, "")
			if res.Status != tc.status {
				t.Fatalf("status = %s, want %s: %s", res.Status, tc.status, res.Detail)
			}
			if strings.Contains(res.Detail, "more than one PEM block") {
				t.Errorf("the bundle was read as one certificate: %s", res.Detail)
			}
			if !strings.Contains(res.Detail, tc.contains) {
				t.Errorf("detail does not say %q: %s", tc.contains, res.Detail)
			}
			if tc.status != doctor.Pass && strings.Contains(res.Remedy, "there is no rotation") || (tc.status != doctor.Pass && !strings.Contains(res.Remedy, "keys rotate-ca")) {
				t.Errorf("the remedy does not point at the rotation: %s", res.Remedy)
			}
		})
	}
}
