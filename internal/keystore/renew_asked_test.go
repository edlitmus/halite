package keystore

import (
	"errors"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/pki"
)

// renewalsThroughRotations renews a node once after each begin and once
// after each abort, n times over. Each of those changes the bundle the
// hub trusts, so the node is behind it each time, and the renewal is the
// one the reconcile loop asks for.
func renewalsThroughRotations(t *testing.T, a *Authority, files pki.Files, n int) error {
	t.Helper()
	for i := 0; i < n; i++ {
		if _, _, err := files.BeginRotation(pki.ECDSAP384, "halostat enrollment CA 2", 365*24*time.Hour, time.Now()); err != nil {
			t.Fatal(err)
		}
		if err := renewAgain(t, a, "web1.example"); err != nil {
			return err
		}
		if err := files.AbortRotation(); err != nil {
			t.Fatal(err)
		}
		if err := renewAgain(t, a, "web1.example"); err != nil {
			return err
		}
	}
	return nil
}

// **A renewal the hub asked for does not count against the limit.** #997:
// a rotation asks every node to renew, and the asks used up the limit of
// MaxSuperseded, after which the hub refused the renewal that would have
// moved the node to the new CA.
func TestRenewalsTheHubAskedForDoNotCountAgainstTheLimit(t *testing.T) {
	a, files := rotatingAuthority(t)
	accepted(t, a, "web1.example")

	if err := renewalsThroughRotations(t, a, files, 2*MaxSuperseded); err != nil {
		t.Fatalf("a renewal after a bundle change was refused: %v", err)
	}
	// Level with the hub now, so the next renewal is the node's own and
	// the asked ones left nothing counted against it.
	if err := renewAgain(t, a, "web1.example"); err != nil {
		t.Errorf("a node-initiated renewal after hub-asked ones: %v", err)
	}
}

// **A loop against an unchanged bundle is still bounded.** The limit is
// there for a compromised or looping node; only the renewal that brings a
// node level with the bundle is exempt, never the ones after it.
func TestARenewalLoopAgainstAnUnchangedBundleStillHitsTheLimit(t *testing.T) {
	a, files := rotatingAuthority(t)
	accepted(t, a, "web1.example")
	if _, _, err := files.BeginRotation(pki.ECDSAP384, "halostat enrollment CA 2", 365*24*time.Hour, time.Now()); err != nil {
		t.Fatal(err)
	}

	var refused error
	renewals := 0
	for i := 0; i < 4*MaxSuperseded && refused == nil; i++ {
		if refused = renewAgain(t, a, "web1.example"); refused == nil {
			renewals++
		}
	}
	if !errors.Is(refused, ErrRefused) {
		t.Fatalf("%d renewals against one unchanged bundle were all taken", renewals)
	}
	// The first was asked for (the node was behind) and the rest counted.
	if renewals != MaxSuperseded+1 {
		t.Errorf("took %d renewals before the refusal, want %d: one asked, %d counted", renewals, MaxSuperseded+1, MaxSuperseded)
	}
}

// **The fact "the hub asked" is the hub's own record, never the request.**
// A node whose record is level with the bundle gets no exemption however
// it renews: Renew takes nothing from the caller that says otherwise.
func TestANodeLevelWithTheBundleIsNotExempt(t *testing.T) {
	a, _ := rotatingAuthority(t)
	accepted(t, a, "web1.example")
	var refused error
	for i := 0; i < 2*MaxSuperseded && refused == nil; i++ {
		refused = renewAgain(t, a, "web1.example")
	}
	if !errors.Is(refused, ErrRefused) {
		t.Fatalf("a node level with the bundle renewed %d times without refusal: %v", 2*MaxSuperseded, refused)
	}
}
