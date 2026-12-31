package tlsauth

import (
	"crypto/x509"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/pki"
	"github.com/halostat/halostat/internal/pki/pkitest"
)

// RefusesP256 answers what crypto/tls does under each GODEBUG tlsauth
// value, and RefusedP256 names a P-256 certificate only when the process
// refuses one. The setting is fixed when a process starts, so each value
// is a child run of this test binary (5.804.7 found t.Setenv does not
// reach crypto/tls). This package is not a main package, so the children
// carry no `//go:debug` default: unset is Go's own, all.
func TestRefusesP256AnswersWhatThisProcessDoes(t *testing.T) {
	if os.Getenv("HALOSTAT_TEST_P256_CHILD") != "" {
		p256Child(t)
		return
	}
	for _, c := range []struct {
		godebug, want string
	}{
		{"", "refuses=false"},
		{"tlsauth=all", "refuses=false"},
		{"tlsauth=no256ecc", "refuses=true"},
		{"tlsauth=pq", "refuses=true"},
	} {
		cmd := exec.Command(os.Args[0], "-test.run=^TestRefusesP256AnswersWhatThisProcessDoes$")
		cmd.Env = append(os.Environ(), "HALOSTAT_TEST_P256_CHILD=1", "GODEBUG="+c.godebug)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("GODEBUG=%q: %v\n%s", c.godebug, err, out)
		}
		got := string(out)
		if !strings.Contains(got, c.want) {
			t.Errorf("GODEBUG=%q: want %s, got:\n%s", c.godebug, c.want, got)
		}
		refuses := c.want == "refuses=true"
		if named := strings.Contains(got, "named-p256=true"); named != refuses {
			t.Errorf("GODEBUG=%q: RefusedP256 named the P-256 CA: %v, want %v:\n%s", c.godebug, named, refuses, got)
		}
		if strings.Contains(got, "named-p384=true") {
			t.Errorf("GODEBUG=%q: RefusedP256 named a P-384 CA:\n%s", c.godebug, got)
		}
	}
}

// p256Child prints what this process answers, for the parent to read.
func p256Child(t *testing.T) {
	p256CA := pkitest.P256CA(t, "p256 CA", time.Hour)
	p384CA, err := pki.NewCA(pki.ECDSAP384, "p384 CA", time.Hour)
	if err != nil {
		fmt.Println("error:", err)
		return
	}
	fmt.Printf("refuses=%v\n", RefusesP256())
	fmt.Printf("named-p256=%v\n", RefusedP256("the CA", []*x509.Certificate{p384CA.Cert, p256CA.Cert}...) != nil)
	fmt.Printf("named-p384=%v\n", RefusedP256("the CA", p384CA.Cert) != nil)
}
