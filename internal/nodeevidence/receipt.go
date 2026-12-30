package nodeevidence

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/halostat/halostat/internal/jobsign"
	"github.com/halostat/halostat/internal/pki"
)

// KindAnchorReceipt is the hub's signed acknowledgement of a head this
// node reported, filed in the node's own chain.
//
// Dotted like every other kind, rather than hyphenated, because the
// kinds are tokens an investigator greps for and a family of them that
// is spelled two ways is a family somebody's grep misses half of.
const KindAnchorReceipt = "anchor.receipt"

// The detail keys of a KindAnchorReceipt record.
//
// `anchored_` rather than plain `seq` and `hash`, because the record
// that holds a receipt has a sequence number and a hash of its own, and
// they are never the ones the receipt is about: a receipt is always
// filed after the head it acknowledges. A reader who took `seq` to be
// the record's own number would check the receipt against the wrong
// record and find a break that is not there.
const (
	ReceiptAnchoredSeq  = "anchored_seq"
	ReceiptAnchoredHash = "anchored_hash"
	ReceiptNode         = "node"
	ReceiptReceived     = "received"
	ReceiptSignature    = "signature"
)

// receiptDomain begins every payload a receipt signs.
//
// The enrollment CA's key is what signs a receipt, and that key's only
// other job is signing certificates and revocation lists, both of which
// are DER and begin 0x30. A payload that begins with an ASCII `h` can
// never be one of those, whatever a node puts in the fields that follow,
// so a receipt the hub was persuaded to sign is a receipt and never a
// certificate. The version is in it so that a later encoding is a
// different domain rather than a reinterpretation of this one.
const receiptDomain = "halite evidence anchor receipt v1\n"

// hashShape is what Log writes into a record's Hash, and so the only
// thing a head can be.
//
// Checked rather than trusted because the hash is the one field of a
// payload the node chooses freely, and the encoding below is unambiguous
// only while no field holds a newline. A node that could send
// "sha256:…\nreceived 1999-…" would otherwise be asking the hub to sign
// a payload that reads as two different receipts.
var hashShape = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// CheckHead reports whether (seq, hash) is something Log could have
// produced as a head: a sequence number from 1, and a SHA-256 in the
// form hashOf writes.
func CheckHead(seq uint64, hash string) error {
	if seq == 0 {
		return errors.New("an evidence head is numbered from 1; 0 is a chain with no records")
	}
	if !hashShape.MatchString(hash) {
		return fmt.Errorf("%q is not an evidence record hash; one is sha256: and 64 lowercase hex digits", hash)
	}
	return nil
}

// ReceiptPayload is the exact byte string a receipt's signature covers.
//
// The encoding is one field per line, each a fixed lowercase name, one
// space, and the value, in this order, every line ending in a newline:
//
//	halite evidence anchor receipt v1
//	node <node id>
//	seq <decimal, no leading zeros>
//	hash <sha256:64 hex digits>
//	received <RFC 3339 timestamp, UTC, nanoseconds as Go's RFC3339Nano prints them>
//
// It is unambiguous because no value can contain a newline: the node id
// is held to pki.ValidateNodeID's alphabet, the sequence number is
// printed by strconv, the hash to hashShape, and the timestamp must
// parse as RFC 3339 and print back identically. That last check matters
// more than it looks. Two spellings of one instant are two payloads, so
// a verifier that normalised the time before checking would accept a
// receipt whose stored text says something its signature does not.
//
// Lines of text rather than JSON on purpose. A JSON encoding is canonical
// only by convention -- key order, escaping, number formatting -- and
// the two sides of this are a hub and a node that may be different
// builds years apart. Four fixed lines are canonical by construction and
// can be checked by hand with printf and openssl.
func ReceiptPayload(nodeID string, seq uint64, hash, received string) ([]byte, error) {
	if err := pki.ValidateNodeID(nodeID); err != nil {
		return nil, fmt.Errorf("an anchor receipt: %w", err)
	}
	if err := CheckHead(seq, hash); err != nil {
		return nil, fmt.Errorf("an anchor receipt: %w", err)
	}
	when, err := time.Parse(time.RFC3339Nano, received)
	if err != nil {
		return nil, fmt.Errorf("an anchor receipt's time %q is not RFC 3339: %w", received, err)
	}
	if when.UTC().Format(time.RFC3339Nano) != received {
		return nil, fmt.Errorf("an anchor receipt's time %q is not in the one spelling a receipt uses (UTC, RFC3339Nano)", received)
	}
	var b strings.Builder
	b.WriteString(receiptDomain)
	b.WriteString("node " + nodeID + "\n")
	b.WriteString("seq " + strconv.FormatUint(seq, 10) + "\n")
	b.WriteString("hash " + hash + "\n")
	b.WriteString("received " + received + "\n")
	return []byte(b.String()), nil
}

// ReceivedNow is the spelling of a receipt's timestamp.
func ReceivedNow(now time.Time) string {
	return now.UTC().Format(time.RFC3339Nano)
}

// SignReceipt signs a receipt with the hub's enrollment CA keys: ec, the
// P-384 CA's, always, and pq, the ML-DSA-87 CA's, when the hub has one
// (DIVERGENCE 5.805).
//
// The answer is base64 of an ASN.1 DER ECDSA signature over the hash of
// ReceiptPayload that the CA key's curve takes (pki.SignatureHash):
// SHA-384 under the default P-384 CA. It was SHA-256 whatever the CA
// (DIVERGENCE 5.786). With pq, a space and base64 of an ML-DSA-87
// signature over ReceiptPayload itself follow: pure FIPS 204, empty
// context, the payload unhashed, as a job's second half is (5.801). The
// payload already begins with receiptDomain, which is the separation the
// FIPS 204 context would otherwise give, and which keeps a receipt from
// ever being a certificate the ML-DSA CA signed: a TBSCertificate is DER
// and begins 0x30.
//
// ECDSA for the first half only. Every CA this build creates is ECDSA,
// and a crypto.Signer holding an RSA key would sign PKCS #1 v1.5 here,
// which SPEC 25.3 does not list for anything; refusing is better than
// producing a receipt with a primitive the inventory does not admit to.
func SignReceipt(ec, pq crypto.Signer, nodeID string, seq uint64, hash, received string) (string, error) {
	if ec == nil {
		return "", errors.New("signing an anchor receipt needs the enrollment CA's key, and this hub does not hold it")
	}
	pub, ok := ec.Public().(*ecdsa.PublicKey)
	if !ok {
		return "", fmt.Errorf("the enrollment CA's key is %T and an anchor receipt is ECDSA", ec.Public())
	}
	if pq != nil && !pki.IsMLDSA87(pq.Public()) {
		return "", fmt.Errorf("the post-quantum CA's key is %T, and an anchor receipt's second half is ML-DSA-87", pq.Public())
	}
	payload, err := ReceiptPayload(nodeID, seq, hash, received)
	if err != nil {
		return "", err
	}
	h, err := pki.SignatureHash(pub.Curve)
	if err != nil {
		return "", err
	}
	digest, err := pki.SignatureDigest(pub.Curve, payload)
	if err != nil {
		return "", err
	}
	der, err := ec.Sign(rand.Reader, digest, h)
	if err != nil {
		return "", fmt.Errorf("signing an anchor receipt: %w", err)
	}
	out := base64.StdEncoding.EncodeToString(der)
	if pq == nil {
		return out, nil
	}
	// crypto.Hash(0): the message is signed as it is, not a digest of it.
	sig, err := pq.Sign(rand.Reader, payload, crypto.Hash(0))
	if err != nil {
		return "", fmt.Errorf("signing an anchor receipt's ML-DSA-87 half: %w", err)
	}
	return out + " " + base64.StdEncoding.EncodeToString(sig), nil
}

// receiptHalves splits a receipt's signature into its P-384 half and its
// ML-DSA-87 half, which is nil when there is none: one or two base64
// fields separated by a space, sorted by length as a job's are
// (jobsign.ParseSignatures), and at most one of each.
func receiptHalves(signature string) (ec, pq []byte, err error) {
	fields := strings.Fields(signature)
	if len(fields) == 0 || len(fields) > 2 {
		return nil, nil, fmt.Errorf("the receipt's signature has %d fields; a receipt has a P-384 signature and at most one ML-DSA-87 signature after it",
			len(fields))
	}
	sigs, err := jobsign.ParseSignatures(fields)
	if err != nil {
		return nil, nil, fmt.Errorf("the receipt's signature: %w", err)
	}
	if len(sigs.EC) != 1 || len(sigs.PQ) > 1 {
		return nil, nil, fmt.Errorf("the receipt's signature has %d P-384 and %d ML-DSA-87 halves; it has one P-384 half and at most one ML-DSA-87 half",
			len(sigs.EC), len(sigs.PQ))
	}
	if len(sigs.PQ) == 1 {
		pq = sigs.PQ[0]
	}
	return sigs.EC[0], pq, nil
}

// VerifyReceipt is VerifyReceiptFrom with one CA.
func VerifyReceipt(ca *x509.Certificate, nodeID string, seq uint64, hash, received, signature string) error {
	if ca == nil {
		return errors.New("checking an anchor receipt needs the enrollment CA certificate")
	}
	return VerifyReceiptFrom([]*x509.Certificate{ca}, nodeID, seq, hash, received, signature)
}

// VerifyStoredReceipt is VerifyStoredReceiptFrom with one CA, and with no
// ML-DSA half required of a receipt that has none.
func VerifyStoredReceipt(ca *x509.Certificate, nodeID string, seq uint64, hash, received, signature string) error {
	if ca == nil {
		return errors.New("checking an anchor receipt needs the enrollment CA certificate")
	}
	_, err := VerifyStoredReceiptFrom([]*x509.Certificate{ca}, false, nodeID, seq, hash, received, signature)
	return err
}

// VerifyReceiptFrom checks a fresh receipt -- the hub's answer, before a
// node files it -- against the CAs the node trusts.
//
// The P-384 half must verify against one of the ECDSA CAs in cas: a
// fresh receipt comes from the hub's current CA, and during a rotation
// the node trusts two (SPEC 7.5). Over the hash the CA's curve takes;
// SHA-256 from a P-384 CA is refused here, as a hub signs SHA-384 from
// 5.786 on.
//
// **The ML-DSA-87 half is required once the node trusts an ML-DSA-87
// CA**, and must verify against one of those -- the rule 5.801 gives a
// job, with a CA in place of a signer's name: every CA a node holds is
// its one hub's, so any of the node's ML-DSA CAs is the hub's. A node
// that trusts none ignores the half, as it cannot check it, and files it
// all the same, so that it is checked once the node is sent the CA.
//
// The CA certificate rather than a separate receipt key, because the
// node already holds it and has already decided to trust it: a second key
// would need its own distribution and its own pinning, and a node that
// learned it from the hub would be trusting the party the receipt exists
// to hold to account.
func VerifyReceiptFrom(cas []*x509.Certificate, nodeID string, seq uint64, hash, received, signature string) error {
	payload, ec, pq, err := receiptParts(cas, nodeID, seq, hash, received, signature)
	if err != nil {
		return err
	}
	if err := verifyEC(cas, payload, ec, false); err != nil {
		return err
	}
	_, err = verifyPQ(cas, payload, pq, true)
	return err
}

// VerifyStoredReceiptFrom checks a receipt already filed in a node's
// chain, where it is a record rather than an answer, against every CA the
// node trusts or has retired (pki.CARetiredFile): a receipt is signed by
// the CA of its day. It answers whether the receipt's ML-DSA-87 half
// verified.
//
// It differs from VerifyReceiptFrom twice, both for receipts a node
// filed before its hub moved, so that the evidence audit does not cry
// tamper over an upgrade:
//
//   - The P-384 half may be over SHA-256 from a P-384 CA, which is what
//     every hub made before 5.786.
//   - The ML-DSA-87 half is required only when requirePQ says so. A node
//     filed P-384-only receipts until its hub had an ML-DSA CA and the
//     node had been sent it (5.804), and they stay what they were. A half
//     that is there is always checked, when the node trusts an ML-DSA CA
//     to check it with, and one that does not verify is a break.
//
// requirePQ is the caller's, because only the caller knows the order:
// the evidence audit sets it once an earlier receipt in the same chain
// carried an ML-DSA half that verified (CheckAnchors). From
// then on the hub has signed both halves of every receipt, so a later
// receipt with only a P-384 half is one that somebody able to forge
// P-384 made. Without that ratchet the second half would protect only
// the receipts a forger chose to forge with it.
func VerifyStoredReceiptFrom(cas []*x509.Certificate, requirePQ bool, nodeID string, seq uint64, hash, received, signature string) (bool, error) {
	payload, ec, pq, err := receiptParts(cas, nodeID, seq, hash, received, signature)
	if err != nil {
		return false, err
	}
	if err := verifyEC(cas, payload, ec, true); err != nil {
		return false, err
	}
	return verifyPQ(cas, payload, pq, requirePQ)
}

func receiptParts(cas []*x509.Certificate, nodeID string, seq uint64, hash, received, signature string) (payload, ec, pq []byte, err error) {
	if len(cas) == 0 {
		return nil, nil, nil, errors.New("checking an anchor receipt needs the enrollment CA certificate")
	}
	payload, err = ReceiptPayload(nodeID, seq, hash, received)
	if err != nil {
		return nil, nil, nil, err
	}
	ec, pq, err = receiptHalves(signature)
	if err != nil {
		return nil, nil, nil, err
	}
	return payload, ec, pq, nil
}

// verifyEC holds when one ECDSA CA in cas verifies der over payload, and
// otherwise answers the first ECDSA CA's error: with one CA that is
// exactly what that CA said, and with several, the current CA comes
// first, which is the one a reader expects to be told about. stored also
// accepts SHA-256 from a P-384 CA (VerifyStoredReceiptFrom).
func verifyEC(cas []*x509.Certificate, payload, der []byte, stored bool) error {
	var first error
	seen := false
	for _, ca := range cas {
		pub, ok := ca.PublicKey.(*ecdsa.PublicKey)
		if !ok {
			continue
		}
		seen = true
		err := verifyECOne(pub, payload, der, stored)
		if err == nil {
			return nil
		}
		if first == nil {
			first = err
		}
	}
	if !seen {
		return fmt.Errorf("none of the %d CA certificates this node holds is ECDSA, and an anchor receipt's first half is", len(cas))
	}
	return first
}

func verifyECOne(pub *ecdsa.PublicKey, payload, der []byte, stored bool) error {
	digest, err := pki.SignatureDigest(pub.Curve, payload)
	if err != nil {
		return err
	}
	if ecdsa.VerifyASN1(pub, digest, der) {
		return nil
	}
	if stored && pub.Curve == elliptic.P384() {
		legacy := sha256.Sum256(payload)
		if ecdsa.VerifyASN1(pub, legacy[:], der) {
			return nil
		}
	}
	return errors.New("the receipt's signature does not verify against the CA certificate")
}

// ErrNoPQHalf is the refusal of a receipt with a P-384 half alone where
// an ML-DSA-87 half is required, distinct so the evidence audit can say
// why it was required.
var ErrNoPQHalf = errors.New("the receipt has only a P-384 half, and this node trusts the hub's ML-DSA-87 CA, " +
	"so it requires an ML-DSA-87 half too (DIVERGENCE 5.805)")

// verifyPQ checks the ML-DSA-87 half against the ML-DSA-87 CAs in cas,
// and answers whether it verified. With no such CA it checks nothing: the
// half cannot be checked, and is not required. With one, a half that is
// there must verify, and a missing half is refused when required.
func verifyPQ(cas []*x509.Certificate, payload, sig []byte, required bool) (bool, error) {
	var keys []*mldsa.PublicKey
	for _, ca := range cas {
		if pki.IsMLDSA87(ca.PublicKey) {
			keys = append(keys, ca.PublicKey.(*mldsa.PublicKey))
		}
	}
	if len(keys) == 0 {
		return false, nil
	}
	if sig == nil {
		if required {
			return false, ErrNoPQHalf
		}
		return false, nil
	}
	for _, k := range keys {
		if mldsa.Verify(k, payload, sig, nil) == nil {
			return true, nil
		}
	}
	return false, errors.New("the receipt's ML-DSA-87 half does not verify against the hub's ML-DSA-87 CA")
}
