// Package jobsign is SPEC 25.6's detached job signing: an operator or a
// CI signer holds a key the hub does not have, and a node can refuse to
// run anything that key did not authorise.
//
// # What it is for
//
// It is the second half of the compromised-hub row of SPEC 25.1's threat
// model, the first being `internal/nodeevidence`. Evidence makes a hub's
// lying detectable afterwards; this makes it ineffective at the time. A
// hub that has been taken over can dispatch anything it likes, and a node
// with `require_job_signature` will run none of it, because the hub has
// nothing to sign with.
//
// # Why ECDSA
//
// `internal/extension` signed bundles with Ed25519 until DIVERGENCE
// 5.791, for good reasons: one key size, no parameters to get wrong.
// This was ECDSA anyway, for three reasons that are specific to signing
// jobs, and since the crypto profile became CNSA 1.0 extensions are
// ECDSA P-384 too. SPEC 25.6 says ECDSA.
// It also says "signing keys may be held in a hardware token", and a PIV
// card or a cloud KMS will sign with ECDSA long before it will sign with
// Ed25519. And the estate's own PKI is already ECDSA, so this is the
// family an operator's key material is already in. The curve is P-384,
// and only P-384, since the crypto profile became CNSA 1.0 (5.789).
//
// The signature is ASN.1 DER, which is what `openssl dgst -verify` reads
// — a test drives that, because a signature format checked only against
// the code that produced it is a format nobody else can produce.
package jobsign

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/halostat/halostat/internal/pki"
)

// Payload is what a signature covers: SPEC 25.6's list, plus the target's
// kind.
//
// The kind is in it because a target without one is ambiguous — `web*` is
// a glob and also a perfectly good single-element list, and they select
// different machines. Signing the text and not the kind would let
// whoever relays the job change which of the two it meant.
type Payload struct {
	JID        string
	Target     string
	TargetKind string
	Fun        string
	Arg        []string
	Kwarg      map[string]any
	Env        string
	// Expires bounds the signature as well as the job: a signature with
	// no expiry is a permanent authorisation to do one thing, and SPEC
	// 6.3 already requires a node to refuse an expired job.
	Expires time.Time
}

// domain separates this signature from everything else this project
// signs, so that a signature over an extension bundle, a token or a state
// tree can never be replayed as a signature over a job. The same
// reasoning as internal/extension's, and the same shape.
//
// It is v2 because v1 was ambiguous, and the version is in the signed
// bytes so that a v1 signature cannot verify as a v2 one by accident.
// v1 wrote a keyword argument's value as bare text, so the boolean `true`
// and the string `"true"` were the same bytes, and so were the list
// `["a","b"]` and the string `["a","b"]`, and `nil` and `"null"`. A node
// honours a dry run only as the boolean, so a hub could turn a signed
// `test: true` into `test: "true"` and the signature still verified on a
// job that then ran for real. DIVERGENCE 5.330.
const domain = "halite-job-v2\x00"

// domainV1 is the format this build no longer accepts. It is kept only so
// that Verify can say *why* an old signature fails -- "signed in the v1
// format; re-sign it" is something an operator can act on in the middle
// of an upgrade, and "does not verify" is not. Nothing ever accepts it.
const domainV1 = "halite-job-v1\x00"

// Canonical is the byte string a signature is computed over.
//
// # The rule
//
// Every field is written as `name` `:` `length` `:` `value` `;`, with the
// length in bytes of the value as written. Lengths are what stop two
// adjacent fields being re-cut into one — without them, a target of `a`
// and a function of `bc` encode the same as a target of `ab` and a
// function of `c`, and one signature would authorise both.
//
// Arguments are counted before they are written, so that dropping the
// last one changes the encoding. Keyword arguments are sorted by name,
// because a map has no order and the two ends of this must agree.
//
// # Keyword values carry their type
//
// Each keyword argument's value is written by `typed`: a tag naming its
// type, then its content. The tags are distinct words, a string and a
// number carry a length, and a list or a mapping carries its count, so
// no value of one type can be spelled as a value of another and no
// container can be re-cut. That is the whole difference from v1, which
// wrote a value's text and lost its type -- and its type is what decides,
// on a node, whether `test` means a dry run.
//
// # Numbers
//
// A number is written by value and not by the text it arrived as, so that
// `1`, `1.0` and a `json.Number` holding either all encode identically.
// An integer goes through int64, which is what keeps SPEC 6.4's promise
// that a 64-bit integer survives — encoding it through float64 would lose
// the last digits of a large one and produce a signature that does not
// verify against the job that was sent. Integral and fractional numbers
// share one tag: JSON has one number type, and `1` and `1.0` are the same
// JSON value, so distinguishing them would only make signatures fail.
//
// # Why it is written down here
//
// SPEC 25.6 allows the signer to be a bridged extension backed by a KMS,
// which means something other than this package will one day produce
// these bytes. The rule above is the interface, and docs/operations.md
// states it for that reader.
func Canonical(p Payload) []byte {
	return canonical(p, domain, typed)
}

// canonicalV1 is the old encoding, for Verify's diagnosis and nothing
// else.
func canonicalV1(p Payload) []byte {
	return canonical(p, domainV1, func(b *strings.Builder, v any) {
		field(b, "value", scalarV1(v))
	})
}

func canonical(p Payload, dom string, value func(*strings.Builder, any)) []byte {
	var b strings.Builder
	b.WriteString(dom)
	field(&b, "jid", p.JID)
	field(&b, "target", p.Target)
	field(&b, "target_kind", p.TargetKind)
	field(&b, "fun", p.Fun)
	fmt.Fprintf(&b, "argc:%d;", len(p.Arg))
	for _, a := range p.Arg {
		field(&b, "arg", a)
	}
	keys := make([]string, 0, len(p.Kwarg))
	for k := range p.Kwarg {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	fmt.Fprintf(&b, "kwargc:%d;", len(keys))
	for _, k := range keys {
		field(&b, "kwarg", k)
		value(&b, p.Kwarg[k])
	}
	field(&b, "env", p.Env)
	expires := ""
	if !p.Expires.IsZero() {
		// UTC and nanoseconds, which is how the job record and the wire
		// both spell an expiry. A signature over a local-time rendering
		// would verify in one timezone and not in another.
		//
		// A zero expiry still encodes, as the empty value, so that
		// Digest has an answer for every payload; Sign and Verify are
		// what refuse one.
		expires = p.Expires.UTC().Format(time.RFC3339Nano)
	}
	field(&b, "expires", expires)
	return []byte(b.String())
}

func field(b *strings.Builder, name, value string) {
	fmt.Fprintf(b, "%s:%d:%s;", name, len(value), value)
}

// typed writes one value with its type, recursively:
//
//	null;
//	bool:true;  bool:false;
//	num:<len>:<decimal>;
//	str:<len>:<bytes>;
//	list:<n>;   then n values
//	map:<n>;    then n of  key:<len>:<name>;  and a value, sorted by name
//
// The node only ever holds what `encoding/json` decoded -- nil, bool,
// json.Number or float64, string, []any and map[string]any -- and the
// signer holds the same, because it signs what WireValues gave back. The
// other integer types are here for a caller building a Payload by hand.
func typed(b *strings.Builder, v any) {
	switch t := v.(type) {
	case nil:
		b.WriteString("null;")
	case bool:
		fmt.Fprintf(b, "bool:%t;", t)
	case json.Number, int, int64, uint64, float64, float32:
		field(b, "num", number(t))
	case string:
		field(b, "str", t)
	case []any:
		fmt.Fprintf(b, "list:%d;", len(t))
		for _, item := range t {
			typed(b, item)
		}
	case []string:
		fmt.Fprintf(b, "list:%d;", len(t))
		for _, item := range t {
			field(b, "str", item)
		}
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		fmt.Fprintf(b, "map:%d;", len(keys))
		for _, k := range keys {
			field(b, "key", k)
			typed(b, t[k])
		}
	default:
		// A type JSON cannot have produced. The node never holds one, so
		// a signature over it can only fail to verify, never verify
		// something else; the Go type is in the bytes so two such
		// values of different types at least do not collide.
		field(b, "unencodable", fmt.Sprintf("%T", v))
	}
}

// scalarV1 is v1's rendering of a keyword value, kept only for
// canonicalV1: bare text, which is the ambiguity v2 exists to remove.
func scalarV1(v any) string {
	switch t := v.(type) {
	case nil:
		return "null"
	case string:
		return t
	case bool:
		return strconv.FormatBool(t)
	case json.Number, int, int64, uint64, float64, float32:
		return number(t)
	}
	normalised := normalise(v)
	encoded, err := json.Marshal(normalised)
	if err != nil {
		return fmt.Sprintf("unencodable:%T", v)
	}
	return string(encoded)
}

// number renders a numeric value by value rather than by spelling.
func number(v any) string {
	switch t := v.(type) {
	case json.Number:
		if i, err := t.Int64(); err == nil {
			return strconv.FormatInt(i, 10)
		}
		if f, err := t.Float64(); err == nil {
			return formatFloat(f)
		}
		return t.String()
	case int:
		return strconv.FormatInt(int64(t), 10)
	case int64:
		return strconv.FormatInt(t, 10)
	case uint64:
		return strconv.FormatUint(t, 10)
	case float32:
		return formatFloat(float64(t))
	case float64:
		return formatFloat(t)
	}
	return fmt.Sprint(v)
}

// formatFloat writes a float that happens to be integral as an integer,
// so that float64(1) and json.Number("1") agree.
func formatFloat(f float64) string {
	if f == float64(int64(f)) {
		return strconv.FormatInt(int64(f), 10)
	}
	return strconv.FormatFloat(f, 'g', -1, 64)
}

// normalise replaces every number inside a structure with its canonical
// form, recursively, so that json.Marshal writes the same bytes whichever
// decoder produced the values. v1 only.
func normalise(v any) any {
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, item := range t {
			out[k] = normalise(item)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, item := range t {
			out[i] = normalise(item)
		}
		return out
	case json.Number:
		return json.RawMessage(number(t))
	case float64, float32, int, int64, uint64:
		return json.RawMessage(number(t))
	}
	return v
}

// SignerKey is a public key a node will accept a signed job from.
//
// Exactly one of Key and PQ is set. A signer that signs with both
// halves is two lines of `job_signer_keys` with the same name, and the
// name is what binds them: see Verify, and hybrid.go.
type SignerKey struct {
	// Name is how an operator refers to it, and what the node records
	// when a signature verifies.
	Name string
	Key  *ecdsa.PublicKey
	// PQ is the ML-DSA-87 half (DIVERGENCE 5.801).
	PQ *mldsa.PublicKey
}

// ParseSignerKey reads `<name> <base64 public key>`, the form
// `job_signer_keys` takes.
//
// The same shape as `extension_trust_keys`, deliberately: an operator
// configuring both should not have to remember two spellings. The key
// itself is a DER SubjectPublicKeyInfo, which is what every other tool
// will hand them — `openssl ec -pubout` writes it, and so does a KMS.
func ParseSignerKey(line string) (SignerKey, error) {
	fields := strings.Fields(strings.TrimSpace(line))
	if len(fields) != 2 {
		return SignerKey{}, fmt.Errorf("a job signer key is `<name> <base64 key>`, not %q", line)
	}
	raw, err := base64.StdEncoding.DecodeString(fields[1])
	if err != nil {
		return SignerKey{}, fmt.Errorf("the key for %s is not base64: %w", fields[0], err)
	}
	parsed, err := x509.ParsePKIXPublicKey(raw)
	if err != nil {
		return SignerKey{}, fmt.Errorf("the key for %s is not a public key in DER SubjectPublicKeyInfo form: %w",
			fields[0], err)
	}
	if pq, ok := parsed.(*mldsa.PublicKey); ok {
		if err := checkPQ(pq.Parameters()); err != nil {
			return SignerKey{}, fmt.Errorf("the key for %s: %w", fields[0], err)
		}
		return SignerKey{Name: fields[0], PQ: pq}, nil
	}
	pub, ok := parsed.(*ecdsa.PublicKey)
	if !ok {
		return SignerKey{}, fmt.Errorf("the key for %s is %T and job signing is ECDSA P-384 and ML-DSA-87", fields[0], parsed)
	}
	if err := checkCurve(pub.Curve); err != nil {
		return SignerKey{}, fmt.Errorf("the key for %s: %w", fields[0], err)
	}
	return SignerKey{Name: fields[0], Key: pub}, nil
}

// ParseSignerKeys reads every line of a signer-key list -- the node's
// `job_signer_keys` or `state_signer_keys` -- and keeps the ones that
// parse. The rest come back as errors for the caller to warn about and
// count, and are never fatal.
//
// Both lists stopped the node on a line that did not parse, on the
// argument that a node trusting fewer keys than were written refuses
// work it should run and finds out too late. The node is now kept up
// instead (DIVERGENCE 5.793): those lists are usually managed by the
// tree, and a node stopped over a line in its own configuration cannot
// be sent the highstate that corrects it. Skipping fails closed -- a
// signature has to verify against a key that is loaded -- and the
// "too late" half is answered by a warning per line and a gauge an
// operator can alert on, rather than by an exit.
func ParseSignerKeys(lines []string) ([]SignerKey, []error) {
	var keys []SignerKey
	var skipped []error
	for _, line := range lines {
		key, err := ParseSignerKey(line)
		if err != nil {
			skipped = append(skipped, err)
			continue
		}
		keys = append(keys, key)
	}
	return keys, skipped
}

// checkCurve refuses a curve this project does not issue on: anything
// but P-384.
//
// P-224 is in the standard library and is below the strength everything
// else here is held to; P-521 is fine cryptographically and is not the
// one the PKI offers, so accepting it would mean a key an operator cannot
// generate with `halostat-hub keys signer create`. P-256 was accepted until
// the crypto profile became CNSA 1.0 (DIVERGENCE 5.789), and is refused
// everywhere a key is read -- a node's trusted signer keys, a signing key
// file, a key about to sign -- so that a job or a tree manifest signed on
// P-256 is refused by every node rather than by some. All are refused by
// name rather than silently, because "the signature does not verify" is
// the wrong message for "this key is not one we accept".
func checkCurve(curve elliptic.Curve) error {
	if curve == elliptic.P384() {
		return nil
	}
	name := "an unnamed curve"
	if curve != nil && curve.Params() != nil {
		name = curve.Params().Name
	}
	if curve == elliptic.P256() {
		return fmt.Errorf("the curve is %s, and job and tree signing accept only P-384 (CNSA 1.0, DIVERGENCE 5.789); "+
			"make a P-384 key with `halostat-hub keys signer create` and give nodes its public half", name)
	}
	return fmt.Errorf("the curve is %s and job signing accepts only P-384", name)
}

// FormatSignerKey renders a public key, *ecdsa.PublicKey or
// *mldsa.PublicKey, as the configuration line for it.
func FormatSignerKey(name string, pub any) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", fmt.Errorf("encoding the public key: %w", err)
	}
	return name + " " + base64.StdEncoding.EncodeToString(der), nil
}

// FormatSignerKeys renders every half of a signing key as the lines a
// node's `job_signer_keys` or `state_signer_keys` takes: the P-384 line
// and, for a hybrid key, the ML-DSA-87 line, under one name.
func FormatSignerKeys(name string, key *PrivateKey) ([]string, error) {
	line, err := FormatSignerKey(name, &key.EC.PublicKey)
	if err != nil {
		return nil, err
	}
	lines := []string{line}
	if key.PQ != nil {
		pq, err := FormatSignerKey(name, key.PQ.PublicKey())
		if err != nil {
			return nil, err
		}
		lines = append(lines, pq)
	}
	return lines, nil
}

// PrivateKey is a signer's private key: the P-384 half every signature
// has, and the ML-DSA-87 half a hybrid signer adds (DIVERGENCE 5.801).
// PQ is nil for a signer made before it, or with
// `--key-algorithm ecdsa-p384`.
type PrivateKey struct {
	EC *ecdsa.PrivateKey
	PQ *mldsa.PrivateKey
}

// The spellings `--key-algorithm` takes. "ecdsa-p256" was one until
// 5.789.
const (
	AlgorithmHybrid = "ecdsa-p384+ml-dsa-87"
	AlgorithmP384   = "ecdsa-p384"
)

// GenerateKey makes a signing key. The default, "", is the hybrid: a
// P-384 key and an ML-DSA-87 key, which is what the crypto profile asks
// for (CNSA 1.0 now, a post-quantum signature beside it). "ecdsa-p384"
// makes the P-384 half alone, for an estate whose nodes are not yet on a
// build that reads a hybrid signature -- a node older than 5.801 refuses
// one, because it reads the signature as a single base64 string.
func GenerateKey(algorithm string) (*PrivateKey, error) {
	switch algorithm {
	case "", AlgorithmHybrid, AlgorithmP384:
		ec, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			return nil, err
		}
		key := &PrivateKey{EC: ec}
		if algorithm != AlgorithmP384 {
			if key.PQ, err = mldsa.GenerateKey(mldsa.MLDSA87()); err != nil {
				return nil, fmt.Errorf("making the ML-DSA-87 half: %w", err)
			}
		}
		return key, nil
	case "ecdsa-p256":
		return nil, fmt.Errorf("%q is no longer a signing algorithm: job and tree signing accept only ecdsa-p384 (CNSA 1.0, DIVERGENCE 5.789)", algorithm)
	}
	return nil, fmt.Errorf("%q is not a signing algorithm; use %s or %s", algorithm, AlgorithmHybrid, AlgorithmP384)
}

// EncodePrivateKey writes a PKCS#8 PEM block per half, P-384 first,
// which is what the rest of this project's key material is in. One file
// holds both, so that `--sign-key` names one thing and an operator
// cannot sign with one signer's P-384 half and another's ML-DSA half.
func EncodePrivateKey(key *PrivateKey) ([]byte, error) {
	if key == nil || key.EC == nil {
		return nil, fmt.Errorf("a signing key has a P-384 half")
	}
	var out []byte
	for _, k := range []any{key.EC, key.PQ} {
		if pq, ok := k.(*mldsa.PrivateKey); ok && pq == nil {
			continue
		}
		der, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			return nil, fmt.Errorf("encoding the signing key: %w", err)
		}
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})...)
	}
	return out, nil
}

// DecodePrivateKey reads the P-384 half of a signing key, ignoring an
// ML-DSA-87 half beside it. It is what a signer that signs a digest
// uses -- `halostat-ext-signer-local` -- because ML-DSA signs the message,
// not a digest of it, and a digest is all such a signer is handed.
func DecodePrivateKey(data []byte) (*ecdsa.PrivateKey, error) {
	key, err := DecodeSigningKey(data)
	if err != nil {
		return nil, err
	}
	return key.EC, nil
}

// DecodeSigningKey reads every half of a signing key: exactly one P-384
// key, and at most one ML-DSA-87 key, each its own PEM block.
//
// Two of either is refused rather than the first taken, because a file
// holding two signers' keys signs as whichever comes first, and which
// that is is not something an operator should have to know.
func DecodeSigningKey(data []byte) (*PrivateKey, error) {
	key := &PrivateKey{}
	rest := data
	blocks := 0
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		blocks++
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			// An operator with an `openssl ecparam` key has SEC 1 rather
			// than PKCS#8, and "not PKCS#8" is not a useful thing to be told
			// when the other form is one line away from working.
			if sec1, sec1Err := x509.ParseECPrivateKey(block.Bytes); sec1Err == nil {
				parsed = sec1
			} else {
				return nil, fmt.Errorf("the signing key is not a PKCS#8 or SEC 1 private key: %w", err)
			}
		}
		switch k := parsed.(type) {
		case *ecdsa.PrivateKey:
			if err := checkCurve(k.Curve); err != nil {
				return nil, err
			}
			if key.EC != nil {
				return nil, fmt.Errorf("the signing key file holds two P-384 keys; a file holds one signer")
			}
			key.EC = k
		case *mldsa.PrivateKey:
			if err := checkPQ(k.PublicKey().Parameters()); err != nil {
				return nil, err
			}
			if key.PQ != nil {
				return nil, fmt.Errorf("the signing key file holds two ML-DSA keys; a file holds one signer")
			}
			key.PQ = k
		default:
			return nil, fmt.Errorf("the signing key is %T and job signing is ECDSA P-384 and ML-DSA-87", parsed)
		}
	}
	if blocks == 0 {
		return nil, fmt.Errorf("the signing key is not PEM")
	}
	if key.EC == nil {
		// An ML-DSA key alone is refused: every signature has a P-384
		// half, which is what a node that trusts no ML-DSA key checks.
		return nil, fmt.Errorf("the signing key file holds no P-384 key; a signer has one, and an ML-DSA-87 key beside it")
	}
	return key, nil
}

// Digest is what a key on curve signs for a payload: the canonical
// encoding hashed with pki.SignatureHash, so SHA-384 for P-384, the one
// curve job signing takes. It was SHA-256 whatever the key (DIVERGENCE
// 5.786).
//
// Exported for a signer that does not speak Payload at all: a hardware
// token or a KMS behind the bridged `signer` extension of SPEC 24.2/25.6
// signs a digest it is handed, and the hub uses this so that a bridged
// signature and one `Sign` produces locally cover exactly the same bytes.
func Digest(curve elliptic.Curve, p Payload) ([]byte, error) {
	return pki.SignatureDigest(curve, Canonical(p))
}

// Sign produces the detached signature for a job: base64 of the P-384
// signature's ASN.1 DER, and for a hybrid key a space and base64 of the
// ML-DSA-87 signature over Canonical(p) itself (hybrid.go says why the
// message and not a digest).
func Sign(key *PrivateKey, p Payload) (string, error) {
	if key == nil || key.EC == nil {
		return "", fmt.Errorf("signing a job needs a key")
	}
	if err := checkCurve(key.EC.Curve); err != nil {
		return "", err
	}
	if p.Expires.IsZero() {
		return "", ErrNoExpiry
	}
	digest, err := Digest(key.EC.Curve, p)
	if err != nil {
		return "", err
	}
	der, err := ecdsa.SignASN1(rand.Reader, key.EC, digest)
	if err != nil {
		return "", fmt.Errorf("signing the job: %w", err)
	}
	out := base64.StdEncoding.EncodeToString(der)
	if key.PQ != nil {
		pq, err := signPQ(key.PQ, Canonical(p))
		if err != nil {
			return "", fmt.Errorf("signing the job: %w", err)
		}
		out += " " + pq
	}
	return out, nil
}

// ErrNoExpiry is the refusal of a signature without an expiry, on either
// side. SPEC 6.3 lets a node refuse a job past its expiry, and a job
// without one is never past it: a signature over it would authorise that
// one thing for ever, to whoever holds a copy.
var ErrNoExpiry = errors.New("a signed job must carry an expiry, and this one carries none")

// ErrOldFormat is a signature made over the v1 encoding, which this build
// refuses because v1 could not tell a boolean from a string.
var ErrOldFormat = errors.New("the job is signed in the v1 format, which this node refuses because it " +
	"cannot tell `true` from `\"true\"`; re-sign it with a current halostat-hub")

// ErrOldDigest is a signature by a P-384 key over SHA-256, which a signer
// before 5.786 made and this build refuses: a P-384 key signs SHA-384.
var ErrOldDigest = errors.New("the job is signed over SHA-256 with a P-384 key, which a signer older than " +
	"this node makes; re-sign it with a current halostat-hub (DIVERGENCE 5.786)")

// Verify checks a signature against every trusted key and answers with
// the name of the one that verified.
//
// Every key is tried rather than the job naming which to use, which is
// `internal/extension`'s reasoning and holds here too: a signature that
// says which key checks it is a signature that can ask to be checked
// against a key the attacker chose. The cost is a few microseconds per
// key, once per job.
//
// The P-384 half always has to verify. Once this node trusts any
// ML-DSA-87 key, the ML-DSA half has to as well, by a key of the same
// name as the P-384 key that verified (CheckPQ, DIVERGENCE 5.801).
func Verify(keys []SignerKey, p Payload, signature string) (string, error) {
	if len(keys) == 0 {
		return "", fmt.Errorf("this node trusts no job signer keys; set job_signer_keys")
	}
	if strings.TrimSpace(signature) == "" {
		return "", fmt.Errorf("the job carries no signature")
	}
	if p.Expires.IsZero() {
		// Before the signature is even decoded: whatever it says, it
		// is a permanent authorisation, and that is refused whoever
		// signed it.
		return "", ErrNoExpiry
	}
	sigs, err := ParseSignatures(strings.Fields(signature))
	if err != nil {
		return "", fmt.Errorf("the job's signature: %w", err)
	}
	if len(sigs.EC) != 1 || len(sigs.PQ) > 1 {
		// A job is signed by one signer. More than one of either half is
		// refused rather than tried, so that what verified is never a
		// question of which of several signatures was looked at.
		return "", fmt.Errorf("the job's signature holds %d P-384 and %d ML-DSA-87 signatures; a signed job carries one P-384 signature and at most one ML-DSA-87 signature",
			len(sigs.EC), len(sigs.PQ))
	}
	der := sigs.EC[0]
	for _, key := range keys {
		if key.Key == nil {
			continue
		}
		digest, err := Digest(key.Key.Curve, p)
		if err != nil {
			continue
		}
		if ecdsa.VerifyASN1(key.Key, digest, der) {
			if err := CheckPQ(keys, key.Name, Canonical(p), sigs.PQ); err != nil {
				return "", fmt.Errorf("the job: %w", err)
			}
			return key.Name, nil
		}
	}
	// Diagnosis only: the job is refused either way. A signature that
	// verifies over the v1 bytes, or over SHA-256 with a P-384 key, was
	// made by a trusted key with a signer older than this node, and the
	// operator needs to be told to re-sign rather than left to suspect
	// the key.
	old := sha256.Sum256(canonicalV1(p))
	for _, key := range keys {
		if key.Key != nil && ecdsa.VerifyASN1(key.Key, old[:], der) {
			return "", fmt.Errorf("%w (it verifies against %s's key in that format)", ErrOldFormat, key.Name)
		}
	}
	short := sha256.Sum256(Canonical(p))
	for _, key := range keys {
		if key.Key != nil && key.Key.Curve == elliptic.P384() && ecdsa.VerifyASN1(key.Key, short[:], der) {
			return "", fmt.Errorf("%w (it verifies against %s's key over SHA-256)", ErrOldDigest, key.Name)
		}
	}
	return "", fmt.Errorf("the signature does not verify against any of this node's %d trusted signer key(s)",
		len(keys))
}

// WireValues puts keyword arguments through the JSON round trip they will
// take on the way to a node.
//
// The signer holds whatever its own command line parser produced -- an
// ordered map from this project's value model, an int64, a
// `json.Number` -- and the node holds whatever `encoding/json` decoded
// from the wire. Those are different Go values for the same JSON, and a
// canonical encoding computed over one does not match the other: an
// ordered map writes its keys in the order they were typed and a
// `map[string]any` writes them sorted, so a signature over a structured
// argument would never verify.
//
// So the signer signs what it is about to send, decoded the way the node
// will decode it. UseNumber, because SPEC 6.4 promises a 64-bit integer
// survives and the default decoder would round it here -- in the one
// place where rounding it changes a signature rather than a value.
func WireValues(kwargs map[string]any) (map[string]any, error) {
	if len(kwargs) == 0 {
		return nil, nil
	}
	encoded, err := json.Marshal(kwargs)
	if err != nil {
		return nil, fmt.Errorf("encoding the job's arguments for signing: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(encoded))
	dec.UseNumber()
	out := map[string]any{}
	if err := dec.Decode(&out); err != nil {
		return nil, fmt.Errorf("reading the job's arguments back for signing: %w", err)
	}
	return out, nil
}
