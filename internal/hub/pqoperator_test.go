package hub

import (
	"context"
	"crypto/tls"
	"strings"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/pki"
	"github.com/halostat/halostat/internal/transport"
)

// An operator presenting only its ML-DSA-87 certificate is an operator to
// the hub, by the name the certificate carries: operator() lets it through
// to the handler, which here refuses it for want of a policy -- the refusal
// that comes after authentication, not before (DIVERGENCE 5.804.6).
func TestAnOperatorsPQCertificateAuthenticatesTheOperator(t *testing.T) {
	p := newPQLab(t)
	pqCA, err := p.lab.files.LoadPQCA(time.Now)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := pki.GeneratePQKey()
	der, err := pqCA.IssueOperatorPQ(key, "ed", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	op := &transport.Client{
		HubURL:  p.url,
		CAs:     p.both,
		Cert:    &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key},
		Timeout: 10 * time.Second,
	}
	t.Cleanup(op.CloseIdleConnections)
	_, err = op.Metrics(context.Background())
	if err == nil || !strings.Contains(err.Error(), "nothing is authorized") {
		t.Fatalf("an operator on its ML-DSA-87 certificate: %v", err)
	}
	if !strings.Contains(p.logs.String(), "cert:CN=ed") {
		t.Errorf("the hub did not judge the request as cert:CN=ed:\n%s", p.logs.String())
	}
}
