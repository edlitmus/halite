package keystore

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// atTheLimit returns an authority whose node has used all its renewals,
// and the serials it replaced.
func atTheLimit(t *testing.T) (*Authority, []string) {
	t.Helper()
	a, _, _, refusal := loopToTheLimit(t, time.Minute)
	if !errors.Is(refusal, ErrRefused) {
		t.Fatalf("the node is not at the limit: %v", refusal)
	}
	var serials []string
	for _, s := range mustGet(t, a, "web1.example").Superseded {
		serials = append(serials, s.Serial)
	}
	return a, serials
}

// **The reset gives the node its eight renewals back and takes nothing
// else.** The record's certificate, serial and key identity are as they
// were, the replaced serials are on the deleted list with their expiry
// and issuer, and the next renewal is allowed. DIVERGENCE 5.842.
func TestResettingRenewalsAllowsTheNextRenewalAndKeepsTheCertificate(t *testing.T) {
	a, serials := atTheLimit(t)
	before := mustGet(t, a, "web1.example")

	reset, err := a.ResetRenewals("web1.example", "ed", "ed-sudo", "looping node", false)
	if err != nil {
		t.Fatal(err)
	}
	if len(reset.Serials) != MaxSuperseded {
		t.Errorf("the reset moved %d serials, want %d", len(reset.Serials), MaxSuperseded)
	}
	after := mustGet(t, a, "web1.example")
	if after.Cert != before.Cert || after.Serial != before.Serial || after.Fingerprint != before.Fingerprint || after.State != Accepted {
		t.Errorf("the reset changed the node's certificate or identity:\nbefore %+v\nafter  %+v", before, after)
	}
	if n := liveSuperseded(after, a.now()); n != 0 {
		t.Errorf("%d serials still count against the limit", n)
	}
	deleted, err := a.Store.ListDeleted()
	if err != nil {
		t.Fatal(err)
	}
	if len(deleted) != len(serials) {
		t.Fatalf("%d tombstones, want %d", len(deleted), len(serials))
	}
	for _, d := range deleted {
		if d.Reason != ReasonSuperseded || d.NotAfter.IsZero() || d.NodeID != "web1.example" {
			t.Errorf("tombstone %+v lacks the reason, expiry or node", d)
		}
	}
	if err := renewAgain(t, a, "web1.example"); err != nil {
		t.Errorf("the renewal after a reset: %v", err)
	}
}

// **Cleared serials stay denied and on the CRL, across a restart.** The
// store and authority are opened again from disk, as a hub that restarts
// does, and nothing but the files is carried over.
func TestSerialsMovedByAResetStayDeniedAndOnTheCRLAfterARestart(t *testing.T) {
	a, serials := atTheLimit(t)
	if _, err := a.ResetRenewals("web1.example", "ed", "", "", false); err != nil {
		t.Fatal(err)
	}

	store, err := Open(a.Store.dir)
	if err != nil {
		t.Fatal(err)
	}
	fresh := &fakeRevoker{revoked: map[string]string{}}
	restarted := &Authority{Store: store, CA: a.CA, Mode: ModeManual, Revoker: fresh, Now: a.Now}
	if _, err := restarted.LoadDenylist(); err != nil {
		t.Fatal(err)
	}
	entries, err := restarted.CRLEntries()
	if err != nil {
		t.Fatal(err)
	}
	onCRL := map[string]bool{}
	for _, e := range entries {
		onCRL[e.Serial] = true
	}
	for _, serial := range serials {
		if reason, denied := fresh.Revoked(serial); !denied || reason != ReasonSuperseded {
			t.Errorf("after a restart %s is denied=%v (%q)", serial, denied, reason)
		}
		if !onCRL[serial] {
			t.Errorf("after a restart %s is not on the CRL", serial)
		}
	}
}

// **The renewal after reset-plus-eight is refused again.** A reset is not
// a standing exemption.
func TestTheLimitAppliesAgainAfterAReset(t *testing.T) {
	a, _ := atTheLimit(t)
	if _, err := a.ResetRenewals("web1.example", "ed", "", "", false); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < MaxSuperseded; i++ {
		if err := renewAgain(t, a, "web1.example"); err != nil {
			t.Fatalf("renewal %d after the reset: %v", i+1, err)
		}
	}
	if err := renewAgain(t, a, "web1.example"); !errors.Is(err, ErrRefused) {
		t.Errorf("the renewal after reset-plus-%d: %v, want a refusal", MaxSuperseded, err)
	}
}

// **The audit trail can be read back.** Who, when, which node, which
// serials, and the reason.
func TestAResetIsRecordedWhereAnOperatorCanListIt(t *testing.T) {
	a, serials := atTheLimit(t)
	if _, err := a.ResetRenewals("web1.example", "ed", "alice", "ticket 12", false); err != nil {
		t.Fatal(err)
	}
	resets, err := a.Store.ListResets("web1.example")
	if err != nil {
		t.Fatal(err)
	}
	if len(resets) != 1 {
		t.Fatalf("%d resets listed, want 1", len(resets))
	}
	r := resets[0]
	if r.Account != "ed" || r.Via != "alice" || r.Reason != "ticket 12" || r.NodeID != "web1.example" || r.At.IsZero() {
		t.Errorf("the record is %+v", r)
	}
	if len(r.Serials) != len(serials) {
		t.Errorf("the record names %d serials, want %d", len(r.Serials), len(serials))
	}
	if other, _ := a.Store.ListResets("web2.example"); len(other) != 0 {
		t.Errorf("another node's list holds %+v", other)
	}
}

func TestADryRunResetMovesNothing(t *testing.T) {
	a, serials := atTheLimit(t)
	reset, err := a.ResetRenewals("web1.example", "ed", "", "", true)
	if err != nil {
		t.Fatal(err)
	}
	if len(reset.Serials) != len(serials) {
		t.Errorf("a dry run reports %d serials, want %d", len(reset.Serials), len(serials))
	}
	if n := liveSuperseded(mustGet(t, a, "web1.example"), a.now()); n != MaxSuperseded {
		t.Errorf("a dry run left %d counting serials, want %d", n, MaxSuperseded)
	}
	if d, _ := a.Store.ListDeleted(); len(d) != 0 {
		t.Errorf("a dry run wrote tombstones: %+v", d)
	}
	if r, _ := a.Store.ListResets(""); len(r) != 0 {
		t.Errorf("a dry run wrote an audit record: %+v", r)
	}
}

// **A crash between the tombstones and the record's list loses nothing,
// and running the command again repairs it without adding files.** The
// crash is made by writing the tombstones the way the command does and
// leaving the record alone.
func TestARepeatedResetAfterACrashDoesNotGrowTheDeletedList(t *testing.T) {
	a, _ := atTheLimit(t)
	rec := mustGet(t, a, "web1.example")
	if err := mkdirOwned(a.Store.deletedDir()); err != nil {
		t.Fatal(err)
	}
	for _, sup := range rec.Superseded {
		if err := a.Store.putDeleted(DeletedCert{Serial: sup.Serial, NodeID: rec.NodeID, NotAfter: sup.NotAfter,
			Reason: ReasonSuperseded, Deleted: sup.At, Issuer: sup.Issuer}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := a.ResetRenewals("web1.example", "ed", "", "", false); err != nil {
		t.Fatal(err)
	}
	if d, _ := a.Store.ListDeleted(); len(d) != MaxSuperseded {
		t.Errorf("%d tombstones after the repair, want %d", len(d), MaxSuperseded)
	}
}

func TestResetRefusesAnUnknownARevokedAndAnUnusedNode(t *testing.T) {
	a, _ := newAuthority(t)
	if _, err := a.ResetRenewals("ghost.example", "ed", "", "", false); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown node: %v, want ErrNotFound", err)
	}
	accepted(t, a, "web1.example")
	if _, err := a.ResetRenewals("web1.example", "ed", "", "", false); !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "nothing to reset") {
		t.Errorf("a node with nothing to reset: %v", err)
	}
	if err := renewAgain(t, a, "web1.example"); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Revoke("web1.example", "compromised"); err != nil {
		t.Fatal(err)
	}
	if _, err := a.ResetRenewals("web1.example", "ed", "", "", false); !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "is revoked") {
		t.Errorf("a revoked node: %v", err)
	}
}
