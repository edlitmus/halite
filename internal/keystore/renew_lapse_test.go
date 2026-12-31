package keystore

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/pki"
)

// loopToTheLimit enrols a node at t0 and renews it MaxSuperseded times,
// step apart, as a looping node does, and returns the clock it left and
// the refusal of the next renewal.
func loopToTheLimit(t *testing.T, step time.Duration) (a *Authority, now *time.Time, t0 time.Time, refusal error) {
	t.Helper()
	a, _ = newAuthority(t)
	t0 = time.Now().UTC().Truncate(time.Second)
	clock := t0
	a.Now = func() time.Time { return clock }
	a.CA.Now = a.Now
	accepted(t, a, "web1.example")
	for i := 0; i < MaxSuperseded; i++ {
		if err := renewAgain(t, a, "web1.example"); err != nil {
			t.Fatalf("renewal %d of %d was refused: %v", i+1, MaxSuperseded, err)
		}
		clock = clock.Add(step)
	}
	refusal = renewAgain(t, a, "web1.example")
	return a, &clock, t0, refusal
}

// **Whether a refused node is left without a certificate, measured.**
// With the default 2160h lifetime, a node that renews MaxSuperseded times
// in a burst is refused at its scheduled half-life renewal and at every
// moment until the certificate it holds expires: every serial it replaced
// was issued with it, so they all expire at the same instant as it does.
// Waiting alone leaves it with nothing, and the refusal must say so.
// DIVERGENCE 5.841.
func TestABurstOfRenewalsIsRefusedUntilTheCertificateItHoldsExpires(t *testing.T) {
	a, now, t0, refusal := loopToTheLimit(t, 0)
	if !errors.Is(refusal, ErrRefused) {
		t.Fatalf("renewal %d: %v, want ErrRefused", MaxSuperseded+1, refusal)
	}
	rec := mustGet(t, a, "web1.example")
	cur, err := pki.DecodeCert([]byte(rec.Cert))
	if err != nil {
		t.Fatal(err)
	}
	expiry := t0.Add(DefaultLifetime)

	*now = t0.Add(DefaultLifetime / 2)
	if !pki.DueForRenewal(cur, *now) {
		t.Fatal("the node's scheduled renewal is not due at half-life")
	}
	if err := renewAgain(t, a, "web1.example"); !errors.Is(err, ErrRefused) {
		t.Errorf("the scheduled renewal at half-life (t0+%s): %v, want a refusal", *now, err)
	}
	*now = expiry.Add(-time.Second)
	if err := renewAgain(t, a, "web1.example"); !errors.Is(err, ErrRefused) {
		t.Errorf("a renewal one second before the certificate expires: %v, want a refusal", err)
	}
	if err := renewAgain(t, a, "web1.example"); !strings.Contains(err.Error(), "so waiting alone would leave it without a working one") ||
		!strings.Contains(err.Error(), "renewal is allowed again at "+expiry.Format(time.RFC3339)) ||
		!strings.Contains(err.Error(), "halostat-hub keys delete") {
		t.Errorf("the refusal does not give the date and the way out:\n%v", err)
	}
	*now = expiry
	if err := renewAgain(t, a, "web1.example"); err != nil {
		t.Errorf("renewal at the instant the certificate expires: %v", err)
	}
}

// **A node that looped a minute apart is refused until a few minutes
// before the certificate it holds expires, not for weeks.** The refusal
// names the date and, since the date is before expiry, does not say that
// waiting alone is fatal.
func TestALoopOfRenewalsIsAllowedAgainMinutesBeforeTheCertificateExpires(t *testing.T) {
	a, now, t0, refusal := loopToTheLimit(t, time.Minute)
	rec := mustGet(t, a, "web1.example")
	expiry := rec.NotAfter.UTC()
	oldest := t0.Add(DefaultLifetime)
	if gap := expiry.Sub(oldest); gap != (MaxSuperseded-1)*time.Minute {
		t.Fatalf("the certificate expires %s after the oldest replaced one, want %s", gap, (MaxSuperseded-1)*time.Minute)
	}

	want := "renewal is allowed again at " + oldest.Format(time.RFC3339) + ", when the oldest replaced one expires (or "
	if !errors.Is(refusal, ErrRefused) || !strings.Contains(refusal.Error(), want) {
		t.Errorf("the refusal lacks %q:\n%v", want, refusal)
	}
	if strings.Contains(refusal.Error(), "waiting alone") {
		t.Errorf("the refusal says waiting is fatal when the date is before expiry:\n%v", refusal)
	}
	*now = oldest.Add(-time.Second)
	if err := renewAgain(t, a, "web1.example"); !errors.Is(err, ErrRefused) {
		t.Errorf("a renewal one second before the date: %v, want a refusal", err)
	}
	*now = oldest
	if err := renewAgain(t, a, "web1.example"); err != nil {
		t.Errorf("a renewal at the date the refusal named: %v", err)
	}
}
