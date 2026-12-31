package keystore

import (
	"slices"

	"github.com/halostat/halostat/internal/pki"
)

// Behind reports how a node's record stands against the hub's CAs:
// whether it has not been sent the bundle the hub trusts now (unsent), and
// whether its certificate is from a CA other than the one the hub issues
// from (oldIssuer). issuer is pki.IssuerIDOfPEM(rec.Cert), passed in so a
// caller looking at every record every few seconds can cache it.
// fingerprints is set.Fingerprints(), passed in for the same reason: it is
// the same for every record, and worked out once per record it was most of
// an idle 25,000-node relay's CPU, about half a core (DIVERGENCE 5.1004).
//
// It is the one answer to "is this node behind the rotation", asked by the
// hub's reconcile loop to decide whom to ask to renew and by `keys
// rotate-ca` to decide whether `switch` or `finish` is safe. Two copies of
// it would be two answers, and the one that matters is that the hub stops
// asking exactly when the command says the step is safe.
//
// A record from before CA rotations has no bundle written down; it was
// sent the one CA there was, the one that issued its certificate. Trusted
// is the start of Bundle, so that CA's fingerprint is at the same index.
func Behind(rec *Record, set *pki.CASet, fingerprints []string, issuer string) (unsent, oldIssuer bool) {
	sent := rec.CABundle
	if len(sent) == 0 {
		for i, ca := range set.Trusted {
			if i < len(fingerprints) && pki.KeyID(ca) == issuer {
				sent = []string{fingerprints[i]}
			}
		}
	}
	return !slices.Equal(sent, fingerprints), issuer != pki.KeyID(set.Issuer.Cert)
}

// RotationProgress is where every node with a live certificate stands in
// a CA rotation: what `keys rotate-ca status` prints and what `switch` and
// `finish` check.
type RotationProgress struct {
	// Live is how many records hold an accepted certificate that has not
	// expired: the nodes the rotation is about.
	Live int `json:"live"`
	// Unsent names the nodes not yet sent the bundle the hub trusts now.
	// Before `switch` they would refuse the hub once its certificate is
	// the new CA's; after `finish` they still trust the old CA.
	Unsent []string `json:"unsent,omitempty"`
	// OldIssuer names the nodes whose certificate is from a CA other than
	// the one the hub issues from. After `switch`, `finish` would lock them
	// out: the hub would no longer trust what they hold.
	OldIssuer []string `json:"old_issuer,omitempty"`
}

// RotationProgress reads every record against set.
func (a *Authority) RotationProgress(set *pki.CASet) (*RotationProgress, error) {
	records, err := a.Store.List()
	if err != nil {
		return nil, err
	}
	now := a.now()
	p := &RotationProgress{}
	fingerprints := set.Fingerprints()
	for _, rec := range records {
		if rec.Status(now) != Accepted || rec.Serial == "" {
			continue
		}
		p.Live++
		unsent, old := Behind(rec, set, fingerprints, pki.IssuerIDOfPEM(rec.Cert))
		if unsent {
			p.Unsent = append(p.Unsent, rec.NodeID)
		}
		if old {
			p.OldIssuer = append(p.OldIssuer, rec.NodeID)
		}
	}
	return p, nil
}
