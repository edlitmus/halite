package hub

import (
	"context"
	"testing"
)

// /v1/whoami answers an operator with its principal, and refuses a
// caller with no certificate, which is what lets halostat-api's readiness
// mean that the hub accepts its certificate (issue 1241, DIVERGENCE
// 5.804.18).
func TestWhoamiAnswersAnOperatorAndRefusesACallerWithNoCertificate(t *testing.T) {
	l := newLab(t)
	got, err := l.operator(t, "api").Whoami(context.Background())
	if err != nil || got != "cert:CN=api" {
		t.Errorf("an operator was answered %q, %v", got, err)
	}
	anonymous, _ := l.node(t)
	if got, err := anonymous.Whoami(context.Background()); err == nil {
		t.Errorf("a caller with no certificate was answered %q", got)
	}
}
