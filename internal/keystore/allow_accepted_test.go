package keystore

import "testing"

// A serial comes off the denylist only if the record, read now, still
// holds it accepted. Reconcile allowed it from a snapshot taken before an
// in-process revoke, which undid the revoke for a tick (finding 134 of the
// 2026-12-10 audit, DIVERGENCE 5.948).
func TestASerialIsAllowedOnlyWhileItsRecordStillHoldsItAccepted(t *testing.T) {
	a, rev := newAuthority(t)
	csr, _ := request(t, "web1.example")
	if _, err := a.Enroll(Request{CSR: csr}); err == nil {
		t.Fatal("a manual enrollment was not pending")
	}
	snapshot, err := a.Accept("web1.example")
	if err != nil {
		t.Fatal(err)
	}
	serial := snapshot.Serial

	// Accepted, and denied by a stale entry: the case Allow exists for.
	rev.Revoke(serial, "left over")
	if err := a.AllowAccepted("web1.example", serial); err != nil {
		t.Fatal(err)
	}
	if _, denied := rev.Revoked(serial); denied {
		t.Error("an accepted record's serial stayed denied")
	}

	// Revoked since the snapshot that still says accepted.
	if _, err := a.Revoke("web1.example", "withdrawn"); err != nil {
		t.Fatal(err)
	}
	if err := a.AllowAccepted(snapshot.NodeID, serial); err != nil {
		t.Fatal(err)
	}
	if _, denied := rev.Revoked(serial); !denied {
		t.Error("a revoked record's serial was allowed again from a stale snapshot")
	}

	// Deleted since: no record to hold it.
	if _, err := a.Delete("web1.example"); err != nil {
		t.Fatal(err)
	}
	if err := a.AllowAccepted(snapshot.NodeID, serial); err != nil {
		t.Fatal(err)
	}
	if _, denied := rev.Revoked(serial); !denied {
		t.Error("a deleted record's serial was allowed again")
	}
}
