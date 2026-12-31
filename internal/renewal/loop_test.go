package renewal

import (
	"context"
	"crypto/x509"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/pki"
)

type warning struct {
	msg string
	kv  map[string]any
}

func runLoopFor(t *testing.T, howLong time.Duration, cert *x509.Certificate, renew func(pki.KeyAlgorithm) (*x509.Certificate, error)) []warning {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), howLong)
	defer cancel()
	var got []warning
	Loop(ctx, "this node's",
		func() (*x509.Certificate, error) { return cert, nil },
		renew, nil,
		func(msg string, kv ...any) {
			w := warning{msg: msg, kv: map[string]any{}}
			for i := 0; i+1 < len(kv); i += 2 {
				w.kv[kv[i].(string)] = kv[i+1]
			}
			got = append(got, w)
		})
	return got
}

// A renewal that falls due while the hub is away is tried again at every
// check, not once, and each failure is logged with when the next try is.
// The loop runs in the caller's goroutine, so the count needs no lock.
//
// What was read before this test pinned it: the loop sleeps
// pki.RenewalCheckEvery between tries (an hour for the 90-day default,
// which is some 1,000 tries across the 45 days between due and expiry),
// never gives up and never backs off. DIVERGENCE 5.827.
func TestARenewalDueWhileTheHubIsAwayIsRetriedAtEveryCheckAndLogged(t *testing.T) {
	t.Parallel()
	// Past halfway of a one-minute certificate, so due now and checked
	// every ten seconds (the floor); still valid for the whole run.
	notBefore := time.Now().Add(-40 * time.Second)
	cert := &x509.Certificate{NotBefore: notBefore, NotAfter: notBefore.Add(time.Minute)}
	attempts := 0
	got := runLoopFor(t, 12*time.Second, cert, func(pki.KeyAlgorithm) (*x509.Certificate, error) {
		attempts++
		return nil, errors.New("connection refused")
	})

	if attempts != 2 {
		t.Fatalf("attempts = %d in 12s, want 2: at once and at the ten-second check", attempts)
	}
	if len(got) != 2 {
		t.Fatalf("%d warnings for 2 failures, want one each: %v", len(got), got)
	}
	for _, w := range got {
		if !strings.Contains(w.msg, "trying again at the next check") || w.kv["next_check"] != "10s" ||
			w.kv["error"] != "connection refused" {
			t.Errorf("a failed renewal while the certificate is valid logged %q %v", w.msg, w.kv)
		}
	}
}

// Once the certificate has expired a retry cannot win, because renewal
// presents the certificate it renews and the hub refuses an expired one at
// the handshake. The loop used to go on saying "trying again at the next
// check" for ever. It still tries (a clock that was wrong comes right), but
// says what the operator has to do instead.
func TestARenewalOfAnExpiredCertificateSaysEnrollingAgainIsTheRemedy(t *testing.T) {
	t.Parallel()
	cert := &x509.Certificate{NotBefore: time.Now().Add(-2 * time.Hour), NotAfter: time.Now().Add(-time.Hour)}
	got := runLoopFor(t, 200*time.Millisecond, cert, func(pki.KeyAlgorithm) (*x509.Certificate, error) {
		return nil, errors.New("remote error: tls: expired certificate")
	})

	if len(got) != 1 {
		t.Fatalf("%d warnings for one failure: %v", len(got), got)
	}
	msg := got[0].msg
	if strings.Contains(msg, "trying again at the next check") {
		t.Errorf("an expired certificate was promised another try: %q", msg)
	}
	for _, want := range []string{"has expired", "enrolling again", "keys delete", "enroll --force"} {
		if !strings.Contains(msg, want) {
			t.Errorf("the warning does not say %q: %q", want, msg)
		}
	}
	if _, ok := got[0].kv["expired"]; !ok {
		t.Errorf("the warning does not carry when it expired: %v", got[0].kv)
	}
}
