package extension

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha512"
	"crypto/subtle"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/halostat/halostat/internal/jobsign"
	"github.com/halostat/halostat/internal/pki"
)

// MerkleRoot is the root of a bundle's file tree: the file half of
// what the signature covers. Manifest.SigningRoot combines it with the
// manifest's other fields, and that is what is signed and pinned.
//
// A tree rather than a hash of the concatenation, because SPEC 24.4
// says so and because the property is worth having: two bundles that
// share files share subtrees, and a diff of what changed between two
// versions is computable without either signature being involved.
//
// Leaves are `SHA-384(path + "\x00" + file digest)`, sorted by path,
// and every node above them is SHA-384 too. It was SHA-256 throughout
// until the crypto profile became CNSA 1.0 (DIVERGENCE 5.791): the tree
// is what a pin fixes and what the signature covers, so it is held to
// the same hash as the signature over it, and a bundle made before that
// has a different root and must be signed again.
// The path is inside the leaf so that renaming a file changes the root
// even when its contents did not — otherwise a bundle could swap which
// file is the executable without changing what it is signed as.
func MerkleRoot(files map[string]string) ([]byte, error) {
	if len(files) == 0 {
		return nil, fmt.Errorf("a bundle with no files has no root")
	}
	paths := make([]string, 0, len(files))
	for rel := range files {
		paths = append(paths, rel)
	}
	sort.Strings(paths)

	level := make([][]byte, 0, len(paths))
	for _, rel := range paths {
		digest, err := hex.DecodeString(files[rel])
		if err != nil {
			return nil, fmt.Errorf("%s has a digest that is not hexadecimal", rel)
		}
		leaf := sha512.New384()
		leaf.Write([]byte(rel))
		leaf.Write([]byte{0})
		leaf.Write(digest)
		level = append(level, leaf.Sum(nil))
	}

	for len(level) > 1 {
		var next [][]byte
		for i := 0; i < len(level); i += 2 {
			if i+1 == len(level) {
				// An odd node is carried up rather than paired with
				// itself, which is the duplication that makes some
				// Merkle constructions forgeable.
				next = append(next, level[i])
				continue
			}
			node := sha512.New384()
			node.Write(level[i])
			node.Write(level[i+1])
			next = append(next, node.Sum(nil))
		}
		level = next
	}
	return level[0], nil
}

// TrustKey is a public key a node will accept an extension from.
//
// Exactly one of Key and PQ is set. A publisher with both is two lines
// of `extension_trust_keys` under one name, which is what `extensions
// key create` prints (DIVERGENCE 5.802).
type TrustKey struct {
	// Name is how an operator refers to it.
	Name string
	// Key is the ECDSA P-384 public key.
	Key *ecdsa.PublicKey
	// PQ is the ML-DSA-87 public key.
	PQ *mldsa.PublicKey
}

// ErrRetiredKey marks a trust key on an algorithm this build no longer
// accepts: Ed25519, which extensions were signed with until DIVERGENCE
// 5.791, or ECDSA on a curve other than P-384.
//
// It is its own error so that the node and the hub can skip such a key
// with a warning instead of refusing to start. A node that will not
// start because of a line in its own configuration cannot be sent the
// highstate that corrects the line; skipping the key fails closed all
// the same, because nothing it signed verifies against the keys left.
var ErrRetiredKey = errors.New("a retired extension signing algorithm")

// ParseTrustKey reads `<name> <base64 public key>`, the form
// `extension_trust_keys` takes. The key is DER SubjectPublicKeyInfo, as
// `halostat-hub keys signer create` prints a job signer's, and must be
// ECDSA on P-384.
//
// It was Ed25519, a raw 32-byte key, chosen because it has one key size
// and no parameters to get wrong. The crypto profile is CNSA 1.0
// (P-384 and SHA-384 wherever halostat chooses), Ed25519 is not in it, and
// a curve check is a parameter this package can get right once. An
// Ed25519 key is refused by name, with ErrRetiredKey, so the message says
// what to do rather than that a signature failed (DIVERGENCE 5.791).
func ParseTrustKey(line string) (TrustKey, error) {
	fields := strings.Fields(strings.TrimSpace(line))
	if len(fields) != 2 {
		return TrustKey{}, fmt.Errorf("a trust key is `<name> <base64 key>`, not %q", line)
	}
	raw, err := base64.StdEncoding.DecodeString(fields[1])
	if err != nil {
		return TrustKey{}, fmt.Errorf("the key for %s is not base64: %w", fields[0], err)
	}
	if len(raw) == ed25519.PublicKeySize {
		return TrustKey{}, retiredEd25519(fields[0])
	}
	parsed, err := x509.ParsePKIXPublicKey(raw)
	if err != nil {
		return TrustKey{}, fmt.Errorf("the key for %s is not a public key in DER SubjectPublicKeyInfo form: %w",
			fields[0], err)
	}
	switch pub := parsed.(type) {
	case ed25519.PublicKey:
		return TrustKey{}, retiredEd25519(fields[0])
	case *mldsa.PublicKey:
		if pub.Parameters() != mldsa.MLDSA87() {
			return TrustKey{}, fmt.Errorf("the key for %s is %s, and extensions accept only ML-DSA-87 "+
				"beside P-384 (CNSA 2.0, DIVERGENCE 5.802)", fields[0], pub.Parameters())
		}
		return TrustKey{Name: fields[0], PQ: pub}, nil
	case *ecdsa.PublicKey:
		if pub.Curve != elliptic.P384() {
			return TrustKey{}, fmt.Errorf("the key for %s is ECDSA on %s, and extensions are signed "+
				"on P-384 only (DIVERGENCE 5.791): %w", fields[0], pub.Curve.Params().Name, ErrRetiredKey)
		}
		return TrustKey{Name: fields[0], Key: pub}, nil
	default:
		return TrustKey{}, fmt.Errorf("the key for %s is %T, and extensions are signed with ECDSA P-384 "+
			"and ML-DSA-87", fields[0], parsed)
	}
}

// ParseTrustKeys reads every `extension_trust_keys` line and keeps the
// ones that parse. The rest come back as errors for the caller to warn
// about, and are never fatal.
//
// The node and the hub both call this, at startup and when they sync.
// Each used to have its own loop, and those loops stopped the program
// over a line that did not parse. A node stopped by a line in its own
// configuration cannot be sent the highstate that corrects it, and the
// openExtensions comment already gave that as the reason extension
// trouble is a warning. A typo did what a bad signature was not allowed
// to do (DIVERGENCE 5.792).
//
// Skipping a line fails closed. A bundle that carries a signature is
// refused when no loaded key verifies it, whatever
// `extension_require_signature` says (Load, in bundle.go), so a skipped key
// gives nothing that key signed a way in. What it costs is when the
// operator finds out: from a warning and a refused bundle, and no
// longer from a node that would not start. A retired key (ErrRetiredKey)
// is the same case with a better message, and was skipped first, in
// 5.791.
//
// One function, so the node and the hub cannot disagree about which
// lines they trust. An extension trusted by one program and not the
// other is what the hub's half of SPEC 24 was written to prevent.
func ParseTrustKeys(lines []string) ([]TrustKey, []error) {
	var keys []TrustKey
	var skipped []error
	for _, line := range lines {
		key, err := ParseTrustKey(line)
		if err != nil {
			skipped = append(skipped, err)
			continue
		}
		keys = append(keys, key)
	}
	return keys, skipped
}

func retiredEd25519(name string) error {
	return fmt.Errorf("the key for %s is Ed25519, which extensions are no longer signed with: make a "+
		"P-384 key with `halostat-hub extensions key create`, sign every bundle again with it, and "+
		"trust it in place of this one (DIVERGENCE 5.791): %w", name, ErrRetiredKey)
}

// FormatTrustKey renders one for the configuration: key is an
// *ecdsa.PublicKey or an *mldsa.PublicKey.
func FormatTrustKey(name string, key any) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return "", err
	}
	return name + " " + base64.StdEncoding.EncodeToString(der), nil
}

// FormatTrustKeys renders every half of a signing key, P-384 first.
func FormatTrustKeys(name string, key *jobsign.PrivateKey) ([]string, error) {
	line, err := FormatTrustKey(name, &key.EC.PublicKey)
	if err != nil {
		return nil, err
	}
	lines := []string{line}
	if key.PQ != nil {
		pq, err := FormatTrustKey(name, key.PQ.PublicKey())
		if err != nil {
			return nil, err
		}
		lines = append(lines, pq)
	}
	return lines, nil
}

// Sign produces the detached signature over a bundle's signing root
// (Manifest.SigningRoot): ECDSA P-384 over SHA-384 of the domain and
// the root, ASN.1 DER, and for a hybrid key the ML-DSA-87 signature over
// the domain and the root themselves, appended (DIVERGENCE 5.802).
//
// Appended, in the one file, rather than in a file of its own: every
// node refuses a bundle holding a file its manifest does not list, an
// older one included, so a second file would break an older node exactly
// as this does, and would add a file to every copy, publish and sync
// path besides. DER says its own length, so the two halves split without
// a tag (splitSignature).
func Sign(key *jobsign.PrivateKey, root []byte) ([]byte, error) {
	if key == nil {
		return nil, fmt.Errorf("there is no signing key")
	}
	if err := checkSigningKey(key.EC); err != nil {
		return nil, err
	}
	digest, err := pki.SignatureDigest(key.EC.Curve, []byte(bundleDomain), root)
	if err != nil {
		return nil, err
	}
	sig, err := ecdsa.SignASN1(rand.Reader, key.EC, digest)
	if err != nil {
		return nil, err
	}
	if key.PQ != nil {
		pq, err := key.PQ.Sign(rand.Reader, pqMessage(root), nil)
		if err != nil {
			return nil, fmt.Errorf("the ML-DSA-87 half: %w", err)
		}
		sig = append(sig, pq...)
	}
	return sig, nil
}

// pqMessage is what the ML-DSA half signs: the domain and the root,
// unhashed, which are what the P-384 half hashes. The empty FIPS 204
// context, for the reason jobsign's hybrid.go gives.
func pqMessage(root []byte) []byte {
	return append([]byte(bundleDomain), root...)
}

// splitSignature cuts manifest.sig into its P-384 half, the one DER
// SEQUENCE at its start, and what follows, which is nothing or one
// ML-DSA-87 signature. Anything else is refused rather than tried.
func splitSignature(signature []byte) (ec, pq []byte, err error) {
	var seq asn1.RawValue
	rest, err := asn1.Unmarshal(signature, &seq)
	if err != nil || seq.Class != asn1.ClassUniversal || seq.Tag != asn1.TagSequence {
		return nil, nil, fmt.Errorf("the signature does not begin with an ASN.1 ECDSA signature")
	}
	switch len(rest) {
	case 0:
		return seq.FullBytes, nil, nil
	case mldsa.MLDSA87().SignatureSize():
		return seq.FullBytes, rest, nil
	}
	return nil, nil, fmt.Errorf("the signature has %d bytes after its P-384 half, and an ML-DSA-87 "+
		"signature is %d", len(rest), mldsa.MLDSA87().SignatureSize())
}

func checkSigningKey(key *ecdsa.PrivateKey) error {
	if key == nil {
		return fmt.Errorf("there is no signing key")
	}
	if key.Curve != elliptic.P384() {
		return fmt.Errorf("the signing key is ECDSA on %s, and extensions are signed on P-384 only "+
			"(DIVERGENCE 5.791)", key.Curve.Params().Name)
	}
	return nil
}

// Verify checks a signature against every trusted key and answers with
// the one that verified.
//
// Every key is tried rather than the signature naming which to use: a
// signature that says which key signed it is a signature that can ask
// to be checked against a key the attacker chose. The cost is well under
// a millisecond per key.
//
// The P-384 half has to verify; once this node trusts any ML-DSA-87
// extension key, the ML-DSA half has to as well, by the key of the same
// name. That is jobsign.CheckPQ, the rule jobs and trees are held to
// (DIVERGENCE 5.801, 5.802), called rather than restated.
func Verify(keys []TrustKey, root, signature []byte) (TrustKey, error) {
	if len(keys) == 0 {
		return TrustKey{}, fmt.Errorf("this node trusts no extension keys; set extension_trust_keys")
	}
	digest, err := pki.SignatureDigest(elliptic.P384(), []byte(bundleDomain), root)
	if err != nil {
		return TrustKey{}, err
	}
	ec, pq, splitErr := splitSignature(signature)
	if splitErr == nil {
		var pqs [][]byte
		if pq != nil {
			pqs = [][]byte{pq}
		}
		for _, key := range keys {
			if key.Key != nil && ecdsa.VerifyASN1(key.Key, digest, ec) {
				if err := jobsign.CheckPQRemedy(signerKeys(keys), key.Name, pqMessage(root), pqs,
					"`halostat-hub extensions key create`"); err != nil {
					return TrustKey{}, fmt.Errorf("the bundle: %w", err)
				}
				return key, nil
			}
		}
	}
	if signedWithEd25519(signature) {
		// Said by name, because "does not verify" sends an operator to
		// the keys, and the keys may be the new ones already.
		return TrustKey{}, fmt.Errorf("the signature is Ed25519, which extensions are no longer " +
			"signed with: sign the bundle again with a P-384 key (`halostat-hub extensions sign`) and " +
			"move its pin to the root that prints (DIVERGENCE 5.791)")
	}
	if splitErr != nil {
		return TrustKey{}, fmt.Errorf("%s: %w", SignatureName, splitErr)
	}
	return TrustKey{}, fmt.Errorf("the signature does not verify against any of this node's %d trusted keys",
		len(keys))
}

// signerKeys is the trust keys in jobsign's shape, for CheckPQ.
func signerKeys(keys []TrustKey) []jobsign.SignerKey {
	out := make([]jobsign.SignerKey, len(keys))
	for i, k := range keys {
		out[i] = jobsign.SignerKey{Name: k.Name, Key: k.Key, PQ: k.PQ}
	}
	return out
}

// signedWithEd25519 reports whether a signature that did not verify has
// the shape of an Ed25519 one: 64 bytes that are not an ASN.1 ECDSA
// signature. Used only to explain a refusal; nothing is accepted on it.
func signedWithEd25519(signature []byte) bool {
	if len(signature) != ed25519.SignatureSize {
		return false
	}
	var sig struct{ R, S *big.Int }
	rest, err := asn1.Unmarshal(signature, &sig)
	return err != nil || len(rest) != 0
}

// signedMessage was the bytes an Ed25519 key signed; an ECDSA key signs
// their SHA-384 (Sign). The domain separator exists so that a signature
// over an extension bundle can never be replayed as a signature over
// anything else this project signs -- a job, a state tree, a token.
//
// v3 since DIVERGENCE 5.791, when the signature became ECDSA P-384 over
// SHA-384 and the root it covers became SHA-384. v2 (5.333) was the
// first root to cover the manifest's fields; v1 covered the files alone.
// Neither can verify now: the key types differ and so does the root. The
// domain changed so that the bytes signed say which format they are, for
// anybody writing a signer of their own. TestTheSigningFormatIsPinned
// holds the domain, the encoding and the root construction to one known
// answer.
const bundleDomain = "halite-extension-bundle-v3\x00"

// DigestFile is the SHA-384 of a file, hexadecimal: 96 characters.
func DigestFile(path string) (string, error) {
	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha512.New384()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// EqualDigest compares two hex digests without a timing signal.
//
// A digest is public, so this is not strictly required — but a
// comparison that leaks where two digests first differ is a habit worth
// not having in code that decides whether to execute something.
func EqualDigest(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(strings.ToLower(a)), []byte(strings.ToLower(b))) == 1
}
