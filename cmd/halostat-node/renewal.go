package main

import (
	"context"
	"crypto/x509"
	"fmt"
	"time"

	"github.com/halostat/halostat/internal/cli"
	"github.com/halostat/halostat/internal/pki"
	"github.com/halostat/halostat/internal/renewal"
	"github.com/halostat/halostat/internal/transport"
)

// lockIdentity takes identityMu and returns its release. A node built
// without one -- only a test's, which is never concurrent -- has nothing
// to lock.
func (n *node) lockIdentity() func() {
	if n.identityMu == nil {
		return func() {}
	}
	n.identityMu.Lock()
	return n.identityMu.Unlock
}

// renewIdentity is SPEC 7.4's renewal, shared by `halostat-node renew` and
// the connect loop: a new key, a certificate for it from the hub, both
// written, the old key kept aside. It returns rather than exits, because
// the connect loop's caller is a goroutine whose failure must be a log
// line and a retry, not the end of the agent.
//
// alg "" keeps the algorithm of the key the node holds. The flag on
// `halostat-node renew` used to default to P-256, so a node enrolled on
// P-384 became a P-256 one the first time anybody renewed it.
func (n *node) renewIdentity(args *cli.Args, alg pki.KeyAlgorithm) (*x509.Certificate, string, error) {
	client, files := n.hubClient(args)
	if client.Cert == nil {
		return nil, "", fmt.Errorf("this node holds no certificate to renew; `halostat-node enroll` is the first step")
	}

	// Held across the hub's answer as well as the writes. The hub
	// revokes the old serial when it issues the new one and asks the
	// node's stream to reconnect; a reconnect that read the files before
	// they were rewritten would present the serial just denied.
	defer n.lockIdentity()()

	got, err := renewal.Identity(context.Background(), client, files, n.nodeID, alg)
	if err != nil {
		return nil, got.Aside, err
	}
	if got.CAErr != nil {
		n.log.Error("this node renewed its certificate and refused the CA bundle the hub sent with it; "+
			"it goes on trusting the CA it had", "error", got.CAErr.Error())
	}
	if got.PQErr != nil {
		n.log.Warn("this node renewed its P-384 certificate and has no ML-DSA-87 one; "+
			"it presents P-384 on every connection until the next renewal", "error", got.PQErr.Error())
	} else if got.PQ {
		n.log.Info("installed this node's ML-DSA-87 certificate beside its P-384 one", "component", "pki")
	}
	if got.PruneErr != nil {
		n.log.Warn("could not remove a key an earlier renewal set aside",
			"error", got.PruneErr.Error(), "removed", len(got.Pruned))
	} else if len(got.Pruned) > 0 {
		n.log.Info("removed keys earlier renewals set aside", "count", len(got.Pruned))
	}
	return got.Cert, got.Aside, nil
}

// renewalCheckEvery is how often the connect loop looks at the
// certificate; see pki.RenewalCheckEvery, which the hub uses too.
func renewalCheckEvery(cert *x509.Certificate) time.Duration {
	return pki.RenewalCheckEvery(cert)
}

// keepRenewed is the renewal SPEC 7.4 says needs no operator. It used to
// need one: the specification, the operations guide and the setting's
// own documentation all said renewal was automatic, and the only caller
// of the renewal was `halostat-node renew`, which nothing ran -- so every
// node would have stopped authenticating 90 days after it enrolled
// (DIVERGENCE 5.195).
//
// It runs for as long as `connect` does. It checks at once, then on
// renewalCheckEvery. A failure is logged and tried again at the next
// check, never fatal: the certificate it failed to replace still works
// until it expires, and `doctor` warns a fortnight before that.
func (n *node) keepRenewed(ctx context.Context, args *cli.Args) {
	n.runRenewals(ctx, func() (*x509.Certificate, error) {
		_, files := n.hubClient(args)
		release := n.lockIdentity()
		defer release()
		return files.ReadCert(pki.NodeCertFile)
	}, func(alg pki.KeyAlgorithm) (*x509.Certificate, error) {
		fresh, aside, err := n.renewIdentity(args, alg)
		if err == nil {
			n.log.Info("renewed this node's certificate", "component", "pki",
				"expires", fresh.NotAfter.UTC().Format(time.RFC3339), "previous_key", aside)
			// At once, rather than at the reconnect the hub's revocation
			// of the old serial causes: a highstate in that second would
			// otherwise go out on a certificate that no longer works.
			client, _ := n.hubClient(args)
			n.link().set(client)
		}
		return fresh, err
	})
}

// runRenewals is keepRenewed's loop with the two things it touches
// passed in, so a test can drive the schedule without a hub. The loop is
// renewal.Loop, which a relay's upstream identity runs too.
func (n *node) runRenewals(ctx context.Context,
	current func() (*x509.Certificate, error),
	renew func(alg pki.KeyAlgorithm) (*x509.Certificate, error)) {
	renewal.Loop(ctx, "this node's", current, renew, n.renewAsked, n.log.Warn)
}

// askRenewal is what the hub's transport.MsgRenew does: the renewal loop
// renews at once rather than when due. Never blocks the stream: a request
// already waiting is the same request, and a node with no loop (a
// one-shot run, a test's node) has a nil channel and renews on its own
// schedule.
func (n *node) askRenewal(msg transport.Message) {
	alg, err := pki.ParseKeyAlgorithm(msg.KeyAlgorithm)
	if msg.KeyAlgorithm == "" || err != nil {
		if err != nil {
			n.log.Warn("the hub asked for a renewal with a key algorithm this node does not know; "+
				"renewing with the key's own", "key_algorithm", msg.KeyAlgorithm)
		}
		alg = ""
	}
	select {
	case n.renewAsked <- alg:
		n.log.Info("the hub asked this node to renew its certificate", "reason", msg.Reason,
			"key_algorithm", string(alg))
	default:
	}
}
