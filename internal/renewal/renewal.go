// Package renewal is SPEC 7.4's renewal of an identity enrolled with a
// hub: a new key, a certificate for it from the hub, both written, the
// old key kept aside, and the loop that decides when.
//
// Two programs hold such an identity. A node renews its own from
// `halostat-node connect`; a relay holds one for its upstream, in
// `relay_pki_dir`, and runs `halostat-hub serve`, which renewed nothing, so
// every relay stopped authenticating upstream 90 days after it enrolled
// (DIVERGENCE 5.263). The sequence lives here rather than in either
// command so that the two cannot drift apart: the order of the writes,
// which key is kept, and when renewal is due are the same question for
// both, and a copy would have been two answers.
package renewal

import (
	"context"
	"crypto"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/halostat/halostat/internal/atomicfile"
	"github.com/halostat/halostat/internal/pki"
	"github.com/halostat/halostat/internal/transport"
)

// Renewed is what a successful renewal produced.
type Renewed struct {
	// Cert is the new certificate, read back from disk.
	Cert *x509.Certificate
	// Aside is where the previous key was moved.
	Aside string
	// Pruned are the keys earlier renewals set aside, now removed, and
	// PruneErr why one could not be. A failed prune is not a failed
	// renewal: the new identity is written and works.
	Pruned   []string
	PruneErr error
	// CAErr is a CA bundle the hub sent and the node would not adopt
	// (CARefusedError). Like PruneErr, not a failed renewal: the new
	// identity is in place, and asking again would revoke it for a
	// refusal no renewal can change.
	CAErr error
	// PQ reports whether an ML-DSA-87 pair was installed, and PQErr why
	// the old one could not be removed or a new one written. Neither is a
	// failed renewal: the P-384 identity is in place, and a node without
	// the pair presents it everywhere (DIVERGENCE 5.804.5).
	PQ    bool
	PQErr error
}

// Identity renews the identity in files over client, which must be
// authenticated by the certificate being renewed, on a new key of alg;
// "" is P-384, the one algorithm this build generates.
//
// "" kept the algorithm of the key held now, so that a node enrolled on
// P-384 did not become P-256 at its first renewal (5.724). With P-256 no
// longer issued (5.789) the same rule would keep a P-256 node P-256 for
// ever, and the hub now refuses to certify that key; so every renewal
// makes a P-384 key, and a P-256 node moves at its next one, under
// whatever CA the hub issues from.
//
// The key is written only once the hub has issued against it: one that
// replaced its key and then failed to get a certificate would have locked
// itself out. The caller holds whatever stops a reconnect from reading
// the files half written; the hub revokes the old serial when it issues
// the new one, so a reconnect between the two writes presents a serial
// that has just been denied.
func Identity(ctx context.Context, client *transport.Client, files pki.Files, nodeID string, alg pki.KeyAlgorithm) (Renewed, error) {
	// A new key at every renewal, so that a stolen one has the bounded
	// life SPEC 7.4 promises rather than a bounded certificate over a
	// permanent key.
	key, err := pki.GenerateKey(alg)
	if err != nil {
		return Renewed{}, err
	}
	var pq crypto.Signer
	if client.CAs.TrustsMLDSA87() {
		if pq, err = pki.GeneratePQKey(); err != nil {
			return Renewed{}, err
		}
	}
	got, err := client.RenewPQ(ctx, key, pq, nodeID)
	if err != nil {
		return Renewed{}, err
	}
	var out Renewed
	// Before anything is installed: the hub revoked the old ML-DSA-87
	// serial with the old P-384 one, and a node interrupted with the new
	// P-384 pair and the old ML-DSA-87 one would present a revoked
	// certificate on every connection that shows it the ML-DSA-87 chain.
	// With neither, it presents P-384 everywhere.
	out.PQErr = RemovePQIdentity(files)
	if err := InstallIdentity(files, got, client.CAs, func() error {
		aside, err := SetKeyAside(files, time.Now())
		if err != nil {
			return err
		}
		out.Aside = aside
		return files.WriteKey(pki.NodeKeyFile, key)
	}); err != nil {
		var refused *CARefusedError
		if !errors.As(err, &refused) {
			return out, err
		}
		out.CAErr = err
	}
	if out.Cert, err = files.ReadCert(pki.NodeCertFile); err != nil {
		return out, err
	}
	if out.PQErr == nil && pq != nil && len(got.PQCertPEM) > 0 {
		out.PQErr = writePQIdentity(files, pq, got.PQCertPEM)
		out.PQ = out.PQErr == nil
	}
	// Only now, with the new key and its certificate both written and
	// read back: until then an earlier key is still the way back.
	out.Pruned, out.PruneErr = PruneKeysAside(files, out.Aside)
	return out, nil
}

// NewCertFile is where an issued certificate waits while its key is put
// in place. See InstallIdentity.
const NewCertFile = pki.NodeCertFile + ".new"

// InstallIdentity puts an issued certificate and its new key in place:
// the certificate first, to node.crt.new, then the key (installKey),
// then the certificate renamed over node.crt.
//
// **The issued certificate is never only in memory** (issue 321, M-26).
// Renewal wrote the key and then the certificate, and the hub revokes the
// old serial when it issues the new one: a node that died, filled its
// disk or failed the write between the two held the new key, the old and
// revoked certificate, and no copy of the one it had just been issued.
// The triage found it recoverable by hand -- delete node.crt and enroll
// again -- and this makes it recoverable on its own. Interrupted at any
// point, the files are either the old pair, or the new key with the new
// certificate in node.crt.new, which Recover installs when the node next
// loads its identity.
//
// trusted is the set of CAs the node trusts now, which the bundle the
// hub sent is held to (adoptCA).
func InstallIdentity(files pki.Files, got *transport.Enrollment, trusted []*x509.Certificate, installKey func() error) error {
	if err := files.WriteCertPEM(NewCertFile, got.CertPEM); err != nil {
		return err
	}
	if err := installKey(); err != nil {
		return err
	}
	if err := atomicfile.Rename(files.Path(NewCertFile), files.Path(pki.NodeCertFile)); err != nil {
		return err
	}
	return adoptCA(files, got, trusted)
}

// Recover finishes an InstallIdentity that was interrupted: when
// node.crt.new goes with node.key, it becomes node.crt. One that does not
// go with the key is from an install that never reached the key, and the
// pair already in place is the identity; it is removed. Recover reports
// whether it installed anything.
func Recover(files pki.Files) (bool, error) {
	if !files.Exists(NewCertFile) || !files.Exists(pki.NodeKeyFile) {
		return false, nil
	}
	if _, err := files.KeyPair(NewCertFile, pki.NodeKeyFile); err != nil {
		return false, os.Remove(files.Path(NewCertFile))
	}
	if err := atomicfile.Rename(files.Path(NewCertFile), files.Path(pki.NodeCertFile)); err != nil {
		return false, err
	}
	return true, nil
}

// RemovePQIdentity removes the ML-DSA-87 pair, if there is one. Every
// issue of a node's certificate ends the ML-DSA-87 one it held
// (DIVERGENCE 5.804.3), so whatever replaces the P-384 pair removes this.
func RemovePQIdentity(files pki.Files) error {
	var errs []error
	for _, name := range []string{pki.NodePQCertFile, pki.NodePQKeyFile} {
		if err := os.Remove(files.Path(name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// writePQIdentity writes the key and then the certificate, so that an
// interruption leaves a key with no certificate, which is not loaded,
// rather than the reverse.
func writePQIdentity(files pki.Files, key crypto.Signer, certPEM []byte) error {
	if err := files.WriteKey(pki.NodePQKeyFile, key); err != nil {
		return err
	}
	return files.WriteCertPEM(pki.NodePQCertFile, certPEM)
}

// WriteIdentity writes the certificate an enrollment or a renewal
// returned, and the CA bundle with it when the hub sent one and it
// continues one the node trusts (adoptCA).
func WriteIdentity(files pki.Files, got *transport.Enrollment, trusted []*x509.Certificate) error {
	if err := files.WriteCertPEM(pki.NodeCertFile, got.CertPEM); err != nil {
		return err
	}
	return adoptCA(files, got, trusted)
}

// CARefusedError is an identity installed with a CA bundle that was not:
// the certificate and key are in place, and ca.crt is what it was,
// because the hub's bundle shares no CA with what the node trusts
// (pki.AdoptCABundle).
//
// Its own type because the identity is not what failed. The hub revoked
// the old serial when it issued the new one, so a caller that treated
// this as a failed renewal and asked again would be asking for another
// certificate, and revoking another, for a refusal that is about the CA
// and that no number of renewals will change. A caller says so loudly and
// carries on with the identity it has.
type CARefusedError struct{ Err error }

func (e *CARefusedError) Error() string {
	return "the certificate was installed, and the CA the hub sent with it was not: " + e.Err.Error()
}

func (e *CARefusedError) Unwrap() error { return e.Err }

// adoptCA takes the CA bundle an enrollment or a renewal carried, if it
// carried one, by the continuity rule. It runs after the certificate is
// in place, never before: the hub has already revoked the old serial by
// the time it answers, and a node that refused to install its new
// certificate over a CA it would not adopt would be left holding a
// revoked one (5.787).
func adoptCA(files pki.Files, got *transport.Enrollment, trusted []*x509.Certificate) error {
	if len(got.CAPEM) == 0 {
		return nil
	}
	if _, err := files.AdoptCABundle(got.CAPEM, trusted); err != nil {
		return &CARefusedError{Err: err}
	}
	return nil
}

// KeyAsidePrefix names a key a renewal moved aside, as opposed to one
// `enroll --force` did. They used to share `node.key.<time>`, and
// nothing pruned either, so a node collected a private key for every
// renewal -- one every 45 days on the default lifetime -- each for a
// certificate the hub had already revoked (DIVERGENCE 5.222). Only the
// renewal's are pruned: a key an operator moved aside by re-enrolling
// was a decision, and may be the one copy of an identity they meant to
// keep.
const KeyAsidePrefix = pki.NodeKeyFile + ".renewed."

// SetKeyAside moves the current key to node.key.renewed.<UTC time> and
// returns where.
func SetKeyAside(files pki.Files, now time.Time) (string, error) {
	aside := files.Path(KeyAsidePrefix + now.UTC().Format("20060102T150405"))
	if err := atomicfile.Rename(files.Path(pki.NodeKeyFile), aside); err != nil {
		return "", err
	}
	return aside, nil
}

// PruneKeysAside removes every key an earlier renewal set aside, keeping
// keep -- the one this renewal just made, which is the way back if the
// new identity turns out to be bad. A key named the old way, before
// renewals were told apart from re-enrollments, is left alone: it cannot
// be told which it was.
func PruneKeysAside(files pki.Files, keep string) ([]string, error) {
	entries, err := os.ReadDir(files.Dir)
	if err != nil {
		return nil, err
	}
	var removed []string
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasPrefix(name, KeyAsidePrefix) {
			continue
		}
		path := files.Path(name)
		if path == keep {
			continue
		}
		if err := os.Remove(path); err != nil {
			return removed, err
		}
		removed = append(removed, path)
	}
	return removed, nil
}

// Loop checks the certificate current reads, at once and then on
// pki.RenewalCheckEvery, and calls renew once it is due (pki.DueForRenewal).
// A failure is passed to warn and tried again at the next check, never
// fatal: the certificate it failed to replace still works until it
// expires. whose names the certificate in those messages -- "this node's",
// "this relay's upstream" -- because a hub that is a relay logs about two
// certificates and the operator needs to know which one is failing.
// It returns when ctx ends.
//
// asked renews at once, due or not, with the key algorithm it carries
// ("" keeps the key's): the hub's transport.MsgRenew, sent through a CA
// rotation (SPEC 7.5) so that the estate is not waiting on every node's
// own schedule. A nil channel is never asked. Scheduled renewals pass "".
func Loop(ctx context.Context, whose string,
	current func() (*x509.Certificate, error),
	renew func(alg pki.KeyAlgorithm) (*x509.Certificate, error),
	asked <-chan pki.KeyAlgorithm,
	warn func(msg string, kv ...any)) {
	var forced *pki.KeyAlgorithm
	for {
		every := time.Hour
		cert, err := current()
		switch {
		case err != nil:
			warn(fmt.Sprintf("could not read %s certificate to see whether it is due for renewal", whose),
				"component", "pki", "error", err.Error())
		case forced != nil || pki.DueForRenewal(cert, time.Now()):
			every = pki.RenewalCheckEvery(cert)
			var alg pki.KeyAlgorithm
			if forced != nil {
				alg, forced = *forced, nil
			}
			if fresh, err := renew(alg); err != nil {
				if time.Now().After(cert.NotAfter) {
					// Renewal presents the certificate it renews, so an
					// expired one is refused at the handshake whatever the
					// hub is doing. Saying "trying again" would promise
					// what only a wrong clock can deliver.
					warn(fmt.Sprintf("%s certificate has expired, and renewal presents the certificate it renews, "+
						"so it will keep failing unless a wrong clock is the cause; "+
						"it is replaced by enrolling again (`halostat-hub keys delete` on the hub, then `enroll --force`)", whose),
						"component", "pki", "expired", cert.NotAfter.UTC().Format(time.RFC3339),
						"next_check", every.String(), "error", err.Error())
				} else {
					warn(fmt.Sprintf("renewing %s certificate failed; trying again at the next check", whose),
						"component", "pki", "expires", cert.NotAfter.UTC().Format(time.RFC3339),
						"next_check", every.String(), "error", err.Error())
				}
			} else {
				every = pki.RenewalCheckEvery(fresh)
			}
		default:
			every = pki.RenewalCheckEvery(cert)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(every):
		case alg := <-asked:
			forced = &alg
		}
	}
}
