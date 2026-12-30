package jobsign

// The ML-DSA-87 half of a signature (DIVERGENCE 5.801).
//
// # Why two signatures and not one
//
// The crypto profile is CNSA 1.0 today with a post-quantum signature
// beside it. A job or a tree signed only with ML-DSA would be refused by
// every node that predates it, and would rest on an algorithm with a few
// years of public analysis; signed only with P-384, it is forgeable by
// whoever first has a large enough quantum computer: it recovers the
// private key from the public one in `job_signer_keys` and signs new
// jobs. (Recording signatures now buys an attacker nothing -- a job is
// checked when it runs, and expires.) Two signatures, both checked, means
// a forger has to break both. It is the idea of the IETF's composite
// signatures without their combined encoding, which is still a draft.
//
// # What a node requires
//
// The P-384 half, always. The ML-DSA half once the node trusts *any*
// ML-DSA-87 key, and then from the signer whose P-384 key verified --
// the name binds them, because two keys are only one signer when an
// operator wrote them under one name. "Any", not "this signer's":
// requiring the second half only of signers that have one would let a
// forger of P-384 pick a signer that has none, and the protection would
// be exactly as strong as the weakest signer's configuration.
//
// So the rollout is: give every signer an ML-DSA half (`keys signer
// create` makes one by default) and sign with it, and only then add the
// ML-DSA lines to the nodes. A node with them refuses a P-384-only
// signature from that moment.
//
// # What the ML-DSA half signs
//
// The message itself -- Canonical(p) for a job, the domain and the
// manifest's bytes for a tree -- and not a digest of it. ML-DSA is
// specified over the message (FIPS 204 "pure" mode, which is what Go and
// RFC 9881 do; there is no pre-hash variant in this build), and it
// hashes internally with SHAKE256. The message already begins with this
// project's domain string, so the FIPS 204 context is left empty: one
// separation rather than two that could disagree, and the form
// `openssl pkeyutl -verify -rawin` checks without options.
//
// It is also why a bridged signer, which is handed a digest, cannot make
// this half yet. A KMS signs ML-DSA over the message or over FIPS 204's
// external mu, and a signer extension speaking that is a later change.

import (
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"fmt"
)

// checkPQ refuses an ML-DSA parameter set other than ML-DSA-87, by name.
// CNSA 2.0 names ML-DSA-87 alone; -44 and -65 are fine algorithms and
// not the ones this estate's profile allows, so a key in either is
// refused when it is read rather than left to fail to verify.
func checkPQ(params mldsa.Parameters) error {
	if params == mldsa.MLDSA87() {
		return nil
	}
	return fmt.Errorf("the key is %s, and job and tree signing accept only ML-DSA-87 (CNSA 2.0, DIVERGENCE 5.801)", params)
}

func signPQ(key *mldsa.PrivateKey, message []byte) (string, error) {
	sig, err := key.Sign(rand.Reader, message, nil)
	if err != nil {
		return "", fmt.Errorf("the ML-DSA-87 half: %w", err)
	}
	return base64.StdEncoding.EncodeToString(sig), nil
}

// SignPQ makes the ML-DSA-87 half over a message, base64, for a caller
// that signs something other than a Payload: treesign signs a manifest.
func SignPQ(key *mldsa.PrivateKey, message []byte) (string, error) {
	return signPQ(key, message)
}

// Signatures is a signature set split by kind.
type Signatures struct {
	// EC is ASN.1 DER ECDSA signatures; PQ is ML-DSA-87 signatures.
	EC, PQ [][]byte
}

// ParseSignatures decodes base64 signatures and sorts them by kind.
//
// By length, because an ML-DSA-87 signature has one length and an ECDSA
// one is DER of two integers, a little over a hundred bytes. Nothing in
// the encoding names the kind, deliberately: a tag would be one more
// thing a forger could set, and the length cannot be set without also
// producing something that does not verify.
func ParseSignatures(fields []string) (Signatures, error) {
	var out Signatures
	pqSize := mldsa.MLDSA87().SignatureSize()
	for _, f := range fields {
		der, err := base64.StdEncoding.DecodeString(f)
		if err != nil {
			return Signatures{}, fmt.Errorf("a signature that is not base64: %w", err)
		}
		switch {
		case len(der) == pqSize:
			out.PQ = append(out.PQ, der)
		case len(der) > 512:
			// Not ECDSA, and not ML-DSA-87: an ML-DSA-44 or -65 signature
			// (2420 and 3309 bytes) arrives here, and is named rather than
			// tried as ECDSA.
			return Signatures{}, fmt.Errorf("a signature of %d bytes is neither ECDSA P-384 nor ML-DSA-87 (%d bytes)", len(der), pqSize)
		default:
			out.EC = append(out.EC, der)
		}
	}
	return out, nil
}

// TrustsPQ reports whether any key is an ML-DSA-87 key, which is what
// makes a node require the ML-DSA half.
func TrustsPQ(keys []SignerKey) bool {
	for _, k := range keys {
		if k.PQ != nil {
			return true
		}
	}
	return false
}

// CheckPQ is the ML-DSA half of the check, after the P-384 half has
// verified under name: nothing if this node trusts no ML-DSA-87 key, and
// otherwise one of pq verifying over message against an ML-DSA-87 key
// named name.
func CheckPQ(keys []SignerKey, name string, message []byte, pq [][]byte) error {
	return CheckPQRemedy(keys, name, message, pq, "`halostat-hub keys signer create`")
}

// CheckPQRemedy is CheckPQ for a signature made with some other command's
// key: an extension bundle's, from `halostat-hub extensions key create`
// (DIVERGENCE 5.802). The rule is the one rule, so that a node cannot
// hold extensions to a weaker one than jobs; only the command a refusal
// sends the operator to differs.
func CheckPQRemedy(keys []SignerKey, name string, message []byte, pq [][]byte, command string) error {
	if !TrustsPQ(keys) {
		return nil
	}
	if len(pq) == 0 {
		return fmt.Errorf("its signature has only a P-384 half (from %s), and this node trusts ML-DSA-87 keys, "+
			"so it requires an ML-DSA-87 half too (DIVERGENCE 5.801); re-sign with a key from "+
			"%s, which makes both", name, command)
	}
	named := false
	for _, k := range keys {
		if k.PQ == nil || k.Name != name {
			continue
		}
		named = true
		for _, sig := range pq {
			if mldsa.Verify(k.PQ, message, sig, nil) == nil {
				return nil
			}
		}
	}
	if !named {
		return fmt.Errorf("its P-384 half verifies against %s's key, and this node trusts no ML-DSA-87 key named %s; "+
			"once a node trusts any ML-DSA-87 key, every signer it accepts needs one (DIVERGENCE 5.801)", name, name)
	}
	// Diagnosis only: the halves were made by two signers.
	for _, k := range keys {
		if k.PQ == nil || k.Name == name {
			continue
		}
		for _, sig := range pq {
			if mldsa.Verify(k.PQ, message, sig, nil) == nil {
				return fmt.Errorf("its P-384 half is %s's and its ML-DSA-87 half is %s's; both halves must be one signer's",
					name, k.Name)
			}
		}
	}
	return fmt.Errorf("its P-384 half verifies against %s's key and its ML-DSA-87 half does not verify against %s's ML-DSA-87 key",
		name, name)
}
