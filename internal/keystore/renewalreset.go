package keystore

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// RenewalReset is the record of one `keys reset-renewals`: the only place
// an operator can read afterwards that the bound on a node's renewals was
// lifted, by whom, and which serials it moved.
//
// The hub had no audit mechanism for its `keys` commands to reuse (`keys
// revoke` is a state on the record, `keys delete` leaves tombstones that
// carry no operator), so the records are kept beside the deleted
// certificates, one file each, and read back by `keys resets`. They are
// never pruned: they are small, one per operator action, and an audit
// trail that expires with the certificates it is about is not one.
// DIVERGENCE 5.843.
type RenewalReset struct {
	At     time.Time `json:"at"`
	NodeID string    `json:"node_id"`
	// Account is the OS account that ran the command, and Via the
	// SUDO_USER the environment named when it was run through sudo. The
	// hub cannot verify either: the command is a local CLI that acts on
	// the store, as `keys delete` is, so this is as much as the hub knows.
	Account string `json:"account"`
	Via     string `json:"via,omitempty"`
	Reason  string `json:"reason,omitempty"`
	// Serials are the replaced certificates that stopped counting against
	// MaxSuperseded and are denied from the deleted certificates instead.
	Serials []ResetSerial `json:"serials"`
}

// ResetSerial is one replaced certificate a reset moved.
type ResetSerial struct {
	Serial   string    `json:"serial"`
	NotAfter time.Time `json:"not_after"`
}

func (s *Store) resetsDir() string { return filepath.Join(s.dir, "resets") }

// ResetRenewals gives a node its renewals back without enrolling it
// again: every replaced serial that counts against MaxSuperseded moves
// from the record to the deleted certificates, where it stays denied and
// on the CRL until it expires exactly as `keys delete` leaves it, and the
// node's record, certificate and key are untouched. With dryRun it
// reports what it would move and writes nothing.
//
// Under the store's lock, in an order a crash cannot hurt: the
// tombstones, then the audit record, then the record's list. A crash
// before the last leaves a serial in both lists, which is denied twice
// and which running the command again repairs (a tombstone is one file
// per serial, so it overwrites rather than grows); no order leaves a
// serial in neither. Serials that do not count (the hub asked for their
// renewal, or they have expired) stay where they are.
func (a *Authority) ResetRenewals(nodeID, account, via, reason string, dryRun bool) (*RenewalReset, error) {
	var done *RenewalReset
	err := a.Store.locked(func() error {
		rec, err := a.Store.get(nodeID)
		if err != nil {
			return err
		}
		if rec.State == Revoked {
			return fmt.Errorf("%w: %s is revoked, and a revoked node is never issued to again (%s)",
				ErrRefused, nodeID, rec.Reason)
		}
		now := a.now()
		var moved, stay []SupersededCert
		for _, sup := range rec.Superseded {
			if sup.Live(now) && !sup.Asked && !sup.PQ {
				moved = append(moved, sup)
			} else {
				stay = append(stay, sup)
			}
		}
		if len(moved) == 0 {
			return fmt.Errorf("%w: %s has no replaced certificate counting against the limit of %d, so there is nothing to reset",
				ErrRefused, nodeID, MaxSuperseded)
		}
		done = &RenewalReset{At: now, NodeID: nodeID, Account: account, Via: via, Reason: reason}
		for _, sup := range moved {
			done.Serials = append(done.Serials, ResetSerial{Serial: sup.Serial, NotAfter: sup.NotAfter})
		}
		if dryRun {
			return nil
		}
		if err := mkdirOwned(a.Store.deletedDir()); err != nil {
			return fmt.Errorf("creating the deleted certificates directory: %w", err)
		}
		for _, sup := range moved {
			// Deleted is when the revocation happened, which the CRL
			// reports: the serial was revoked when it was replaced.
			d := DeletedCert{Serial: sup.Serial, NodeID: nodeID, NotAfter: sup.NotAfter,
				Reason: ReasonSuperseded, Deleted: sup.At, Issuer: sup.Issuer}
			if err := a.Store.putDeleted(d); err != nil {
				return err
			}
			if a.Revoker != nil {
				a.Revoker.Revoke(sup.Serial, ReasonSuperseded)
			}
		}
		if err := a.Store.putReset(done); err != nil {
			return err
		}
		rec.Superseded = stay
		if err := a.Store.put(rec); err != nil {
			return err
		}
		return a.Store.pruneDeleted(now)
	})
	if err != nil {
		return nil, err
	}
	return done, nil
}

// putReset writes the audit record under a name that sorts by time. The
// caller holds the lock, so the name is free when it is chosen.
func (s *Store) putReset(r *RenewalReset) error {
	if err := mkdirOwned(s.resetsDir()); err != nil {
		return fmt.Errorf("creating the renewal resets directory: %w", err)
	}
	raw, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return fmt.Errorf("encoding the renewal reset of %s: %w", r.NodeID, err)
	}
	stamp := r.At.UnixNano()
	for {
		path := filepath.Join(s.resetsDir(), fmt.Sprintf("%020d.json", stamp))
		_, err := os.Stat(path)
		if errors.Is(err, fs.ErrNotExist) {
			return writeAtomic(path, append(raw, '\n'), 0o600)
		}
		if err != nil {
			return fmt.Errorf("checking %s: %w", path, err)
		}
		stamp++
	}
}

// ListResets returns the renewal resets, oldest first, of nodeID or, when
// it is empty, of every node.
func (s *Store) ListResets(nodeID string) ([]RenewalReset, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entries, err := os.ReadDir(s.resetsDir())
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("reading the renewal resets at %s: %w", s.resetsDir(), err)
	}
	var out []RenewalReset
	for _, e := range entries {
		if e.IsDir() || filepath.Ext(e.Name()) != ".json" {
			continue
		}
		path := filepath.Join(s.resetsDir(), e.Name())
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("reading %s: %w", path, err)
		}
		var r RenewalReset
		if err := json.Unmarshal(raw, &r); err != nil {
			return nil, fmt.Errorf("the renewal reset at %s is not readable: %w", path, err)
		}
		if nodeID == "" || r.NodeID == nodeID {
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].At.Before(out[j].At) })
	return out, nil
}
