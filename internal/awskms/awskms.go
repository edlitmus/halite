// Package awskms signs digests with an asymmetric key held in AWS KMS.
//
// SPEC 4.3 asks for a detached signature per release artifact and
// deferred it on one question: where a signing key lives, given that a
// long-lived key does not belong on a hosted runner. A KMS key answers
// that by not living anywhere a process can read. The private half is
// generated inside the service's HSMs and never leaves them; what a
// caller holds is permission to ask for a signature over a digest, and
// every such request is a CloudTrail record naming who asked. The same
// call is what SPEC 25.6's "signer backed by a KMS" needs for jobs, so
// this package is written to serve both and is tied to neither.
//
// # Two operations, no SDK
//
// Sign and GetPublicKey are each one JSON 1.1 POST with a target header,
// signed with SigV4 by internal/awsauth. That is the whole protocol, and
// the reasoning is cmd/halostat-ext-aws-secrets's: one operation is not a
// reason to link an SDK, and SPEC 4.2's allowlist would not admit one.
//
// # The signature is checked before it is returned
//
// Sign verifies what KMS answered against the key's public half before
// handing it back. A signature is a claim, and this project's rule is
// that a claim nobody demonstrated is a defect: a wrong key id, a key
// whose algorithm does not match, or a response that was altered on the
// way all produce bytes that look like a signature and are not one. The
// cost is one GetPublicKey per client and one ECDSA verification per
// signature, which is nothing beside the HTTPS round trip.
//
// # SHA-384 digests and P-384 keys only
//
// KMS pairs each elliptic curve with exactly one signing algorithm: an
// ECC_NIST_P256 key signs ECDSA_SHA_256 and an ECC_NIST_P384 key signs
// ECDSA_SHA_384, and the digest handed to it must be the one that
// algorithm names. This package asks for ECC_NIST_P384 and
// ECDSA_SHA_384 and nothing else, because that is CNSA 1.0's pair --
// P-384 with SHA-384 -- and the project's crypto profile is CNSA 1.0
// wherever halostat chooses (pki.SignatureHash pairs a P-384 key with
// SHA-384 in the same way for every other signature halostat makes).
//
// It was P-256 and SHA-256 only until December 2026, and the change was
// a flag day rather than a transition, chosen as one: a P-256 key is
// refused by name, at GetPublicKey and at ParsePEM alike, with
// what to do about it, rather than accepted alongside. Accepting both
// would have meant a verifier choosing the hash from the key, and a
// release key is one key, so there is nothing for a second curve to be
// kept for but a release signed at the weaker strength. The cost is
// paid once and on purpose: until an ECC_NIST_P384 key existed and its
// public half was committed, `make release-sign` refused, and so did
// `release-verify` against the old P-256 key. The P-384 key was made on
// 2026-12-07 and is contrib/keys/halostat-release.pub; the P-256 one is
// kept as halostat-release-p256.pub for the releases it signed (5.789.1).
//
// Refusing a P-256 key here, rather than letting the request reach the
// service, is also what keeps the message about the key: by its API
// reference KMS refuses a digest whose length is not the one the
// algorithm names, and a message about message length says nothing
// about which key was wrong. (That refusal is the reference's claim;
// nobody here has watched the service give it.)
//
// # What has and has not been demonstrated
//
// The request and response shapes here are from the KMS API reference.
// The unit tests drive a fake that was written from the same reference,
// so they hold this code to the documentation and not to the service.
// TestLiveKMS* in live_test.go is what holds it to the service, and it
// needs a real key. TestLiveKMSSignsADigestThisBuildVerifies has run on
// the P-384 path: 2026-12-07, on beastie (FreeBSD 15.1), against the
// release key in us-west-2. KMS signed a 48-byte SHA-384 digest, the
// 103-byte DER signature verified here, and OpenSSL 3.5.9 said
// "Verified OK" (DIVERGENCE 5.789.1). What that did not cover: a refusal
// from the service (the P-256 and digest-length ones are the fake's,
// from the reference), and halostat-ext-signer-kms's own live test, which
// was skipped for want of its key variable.
package awskms

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/halostat/halostat/internal/awsauth"
	"github.com/halostat/halostat/internal/fips"
)

// maxBody bounds one KMS response. A public key and a signature are
// each under a kilobyte; a megabyte leaves room for the service's own
// error messages and stops a wrong endpoint from being read without
// bound.
const maxBody = 1 << 20

// Algorithm is the one signing algorithm this package asks for, and
// Spec the one key spec it accepts. See the package comment for why
// they are not chosen per key.
const (
	Algorithm = "ECDSA_SHA_384"
	Spec      = "ECC_NIST_P384"
)

// DigestSize is the length of the digest Sign takes: SHA-384's, the
// digest ECDSA_SHA_384 names.
const DigestSize = sha512.Size384

// Digest is what Sign signs. An array rather than a slice so that a
// SHA-256 digest handed over by mistake is a compile error at the
// caller, not a refusal from the service.
type Digest = [DigestSize]byte

// p256Remedy is what to do when the key is the P-256 kind this package
// used to take. It names the Makefile target and the file because the
// person reading it is holding the old key and wants the next command,
// not a reference to the CNSA suite.
const p256Remedy = "halostat signs through KMS with " + Spec + " keys and " + Algorithm + " only (CNSA 1.0). " +
	"Create an " + Spec + " key with usage SIGN_VERIFY to replace it; for release signing, " +
	"print its public half with `make release-pubkey RELEASE_KEY=<key>` (that is `relsign pubkey -key <key>`) " +
	"and commit it as contrib/keys/halostat-release.pub"

// Client signs with one KMS key.
//
// Region is required: KMS keys are regional, and a request signed for
// the wrong region is refused by the service with a message about the
// signature rather than the region. Partition decides the endpoint's
// domain the way every AWS client in this project does.
type Client struct {
	// KeyID is a key id, an alias (`alias/halostat-release`), or either
	// one's ARN. The service accepts all four spellings.
	KeyID     string
	Region    string
	Partition string
	Provider  *awsauth.Provider
	// Endpoint overrides the host, for the tests.
	Endpoint string
	HTTP     *http.Client
	Timeout  time.Duration
	// Now is the clock, for the tests.
	Now func() time.Time

	mu  sync.Mutex
	pub *PublicKey
	// pq is PQPublicKey's answer, cached as pub is (mldsa.go).
	pq *PublicKey
}

// PublicKey is the public half of a KMS key, with what the service said
// about it.
type PublicKey struct {
	// ARN is the key's full ARN, which the service answers even when it
	// was asked by alias. It names the account and region, which is
	// what an operator wants in a log line.
	ARN string
	// Spec is the service's name for the curve, `ECC_NIST_P384`.
	Spec string
	// Usage is `SIGN_VERIFY` for a signing key. Anything else cannot
	// sign and is refused up front.
	Usage string
	// Key is the P-384 key; PQ the ML-DSA-87 one (mldsa.go). Exactly
	// one is set: PublicKey and ParsePEM answer with Key, PQPublicKey
	// and ParsePQPEM with PQ.
	Key *ecdsa.PublicKey
	PQ  *mldsa.PublicKey
	// DER is the SubjectPublicKeyInfo exactly as the service returned
	// it, so a committed public key file can be compared byte for byte
	// rather than through a parse that might normalise something.
	DER []byte
}

// PEM renders the key as `openssl` and every other tool reads it.
func (p *PublicKey) PEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: p.DER})
}

// Fingerprint is the SHA-256 of the DER, hex, for a release note or a
// log line to name the key without printing it.
//
// Still SHA-256 under the P-384 profile, deliberately: it is a name for
// a key a person compares by eye against another copy of the same
// name, never an input to a signature, and `openssl pkey -pubin
// -outform DER | sha256sum` reproduces it with the tools an operator
// already has. Changing it would change every fingerprint already
// written down for no gain in what a signature proves.
func (p *PublicKey) Fingerprint() string {
	sum := sha256.Sum256(p.DER)
	return "SHA256:" + hex.EncodeToString(sum[:])
}

// ParsePEM reads a public key file written by PEM, or by
// `openssl ec -pubout`, into the same shape GetPublicKey answers with,
// so the two can be compared.
func ParsePEM(data []byte) (*PublicKey, error) {
	block, rest := pem.Decode(data)
	if block == nil {
		return nil, errors.New("not a PEM public key")
	}
	if block.Type != "PUBLIC KEY" {
		return nil, fmt.Errorf("a PEM block of type %q, not PUBLIC KEY", block.Type)
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("more than one PEM block; a release public key file holds exactly one")
	}
	pub, err := parseSPKI(block.Bytes)
	if err != nil {
		return nil, err
	}
	return &PublicKey{Key: pub, DER: block.Bytes, Spec: Spec, Usage: "SIGN_VERIFY"}, nil
}

func parseSPKI(der []byte) (*ecdsa.PublicKey, error) {
	parsed, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, fmt.Errorf("not a public key in DER SubjectPublicKeyInfo form: %w", err)
	}
	pub, ok := parsed.(*ecdsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("the key is %T and this signs with ECDSA", parsed)
	}
	switch pub.Curve {
	case elliptic.P384():
		return pub, nil
	case elliptic.P256():
		// Named on its own because it is the key every existing
		// installation holds, and its holder needs the remedy.
		return nil, fmt.Errorf("the key is on P-256 (ECC_NIST_P256), which this no longer signs with: %s", p256Remedy)
	}
	name := "an unnamed curve"
	if pub.Curve != nil && pub.Curve.Params() != nil {
		name = pub.Curve.Params().Name
	}
	return nil, fmt.Errorf("the key is on %s; this signs SHA-384 digests, which KMS pairs with %s (P-384) only", name, Spec)
}

func (c *Client) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *Client) http() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	return &http.Client{Timeout: timeout, Transport: fips.Transport()}
}

func (c *Client) provider() *awsauth.Provider {
	if c.Provider != nil {
		return c.Provider
	}
	c.Provider = &awsauth.Provider{Partition: c.Partition, Region: c.Region, Now: c.Now}
	return c.Provider
}

// endpoint is the KMS host for the region.
//
// Built from the partition rather than hardcoded, for the reason
// internal/awsauth gives: an endpoint for the commercial partition is
// wrong in GovCloud and in China. GovCloud's KMS hosts are under
// `amazonaws.com` like the commercial ones; only China differs.
//
// In FIPS mode, or with AWS_USE_FIPS_ENDPOINT=true, the host is
// `kms-fips` (awsauth.UseFIPSEndpoint, DIVERGENCE 5.796). An endpoint
// named explicitly is used as it is: whoever named it chose the host.
func (c *Client) endpoint() (string, error) {
	if c.Endpoint != "" {
		return strings.TrimSuffix(c.Endpoint, "/"), nil
	}
	useFIPS, err := awsauth.UseFIPSEndpoint(nil)
	if err != nil {
		return "", err
	}
	suffix := "amazonaws.com"
	if c.Partition == "aws-cn" {
		suffix = "amazonaws.com.cn"
	}
	return "https://" + awsauth.FIPSService("kms", useFIPS) + "." + c.Region + "." + suffix, nil
}

// apiError is how KMS reports a refusal: HTTP 400 with a JSON body
// naming the exception. The message's key is spelled both ways across
// AWS services, so both are read.
type apiError struct {
	Type     string `json:"__type"`
	Message  string `json:"message"`
	Message2 string `json:"Message"`
}

// call makes one signed KMS request and answers with the body.
func (c *Client) call(ctx context.Context, target string, request any) ([]byte, error) {
	if c.KeyID == "" {
		return nil, errors.New("no KMS key id")
	}
	if c.Region == "" {
		return nil, errors.New("no region; KMS keys are regional, so a key id alone does not name one")
	}
	creds, err := c.provider().Retrieve(ctx)
	if err != nil {
		return nil, fmt.Errorf("resolving AWS credentials: %w", err)
	}
	body, err := json.Marshal(request)
	if err != nil {
		return nil, err
	}
	endpoint, err := c.endpoint()
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint+"/", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-amz-json-1.1")
	req.Header.Set("X-Amz-Target", "TrentService."+target)
	req.ContentLength = int64(len(body))

	sum := sha256.Sum256(body)
	signer := awsauth.Signer{Region: c.Region, Service: "kms"}
	if err := signer.Sign(req, creds, hex.EncodeToString(sum[:]), c.now()); err != nil {
		return nil, err
	}

	res, err := c.http().Do(req)
	if err != nil {
		return nil, fmt.Errorf("reaching %s: %w", endpoint, awsauth.ExplainFIPSHost(err, req.URL.Host))
	}
	defer res.Body.Close()
	resBody, err := io.ReadAll(io.LimitReader(res.Body, maxBody))
	if err != nil {
		return nil, err
	}
	if res.StatusCode != http.StatusOK {
		// The service's own message is the useful part -- it says
		// which of "no such key", "not allowed", "wrong region" and
		// "wrong algorithm for this key" happened -- and it carries no
		// key material.
		var apiErr apiError
		_ = json.Unmarshal(resBody, &apiErr)
		msg := apiErr.Message
		if msg == "" {
			msg = apiErr.Message2
		}
		if apiErr.Type != "" || msg != "" {
			return nil, fmt.Errorf("kms %s: %s answered %d: %s %s",
				target, endpoint, res.StatusCode, apiErr.Type, msg)
		}
		return nil, fmt.Errorf("kms %s: %s answered %d", target, endpoint, res.StatusCode)
	}
	return resBody, nil
}

// getPublicKeyResponse is the part of GetPublicKey's answer that is used.
type getPublicKeyResponse struct {
	KeyID             string   `json:"KeyId"`
	PublicKey         string   `json:"PublicKey"`
	KeySpec           string   `json:"KeySpec"`
	KeyUsage          string   `json:"KeyUsage"`
	SigningAlgorithms []string `json:"SigningAlgorithms"`
}

// PublicKey fetches the key's public half, once per client.
//
// Cached, because Sign needs it for every signature and the key does
// not change under a client: KMS does not rotate asymmetric keys in
// place, and a rotation is a new key with a new id.
func (c *Client) PublicKey(ctx context.Context) (*PublicKey, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.pub != nil {
		return c.pub, nil
	}
	body, err := c.call(ctx, "GetPublicKey", map[string]string{"KeyId": c.KeyID})
	if err != nil {
		return nil, err
	}
	var parsed getPublicKeyResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, fmt.Errorf("kms GetPublicKey: the response is not readable: %w", err)
	}
	der, err := base64.StdEncoding.DecodeString(parsed.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("kms GetPublicKey: the public key is not base64: %w", err)
	}
	if parsed.KeyUsage != "SIGN_VERIFY" {
		return nil, fmt.Errorf("kms key %s has usage %q and cannot sign; a signing key is SIGN_VERIFY",
			c.KeyID, parsed.KeyUsage)
	}
	pub, err := parseSPKI(der)
	if err != nil {
		return nil, fmt.Errorf("kms key %s (%s): %w", c.KeyID, parsed.KeySpec, err)
	}
	// Belt and braces: the curve check above already implies this, but
	// the service states which algorithms the key signs and a key that
	// does not list the one about to be asked for will refuse it.
	found := false
	for _, a := range parsed.SigningAlgorithms {
		if a == Algorithm {
			found = true
		}
	}
	if !found {
		return nil, fmt.Errorf("kms key %s signs %v, not %s", c.KeyID, parsed.SigningAlgorithms, Algorithm)
	}
	c.pub = &PublicKey{ARN: parsed.KeyID, Spec: parsed.KeySpec, Usage: parsed.KeyUsage, Key: pub, DER: der}
	return c.pub, nil
}

// signResponse is the part of Sign's answer that is used.
type signResponse struct {
	KeyID            string `json:"KeyId"`
	Signature        string `json:"Signature"`
	SigningAlgorithm string `json:"SigningAlgorithm"`
}

// Sign asks KMS for an ECDSA signature over a SHA-384 digest and answers
// with it in ASN.1 DER -- the form `ecdsa.VerifyASN1`, `openssl dgst
// -sha384 -verify` and internal/jobsign all take.
//
// MessageType is DIGEST: the caller hashed the artifact and KMS signs
// the hash, so the bytes of a release archive never go to the service.
// The returned signature is verified against the key's public half
// before it is returned; see the package comment.
func (c *Client) Sign(ctx context.Context, digest Digest) ([]byte, error) {
	pub, err := c.PublicKey(ctx)
	if err != nil {
		return nil, err
	}
	body, err := c.call(ctx, "Sign", map[string]string{
		"KeyId":            c.KeyID,
		"Message":          base64.StdEncoding.EncodeToString(digest[:]),
		"MessageType":      "DIGEST",
		"SigningAlgorithm": Algorithm,
	})
	if err != nil {
		return nil, err
	}
	var parsed signResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, fmt.Errorf("kms Sign: the response is not readable: %w", err)
	}
	if parsed.SigningAlgorithm != "" && parsed.SigningAlgorithm != Algorithm {
		return nil, fmt.Errorf("kms Sign: asked for %s and the service answered with %s",
			Algorithm, parsed.SigningAlgorithm)
	}
	der, err := base64.StdEncoding.DecodeString(parsed.Signature)
	if err != nil {
		return nil, fmt.Errorf("kms Sign: the signature is not base64: %w", err)
	}
	if !ecdsa.VerifyASN1(pub.Key, digest[:], der) {
		return nil, fmt.Errorf("kms Sign: the signature from %s does not verify against that key's own public half; refusing to return it",
			pub.ARN)
	}
	return der, nil
}

// NewClient is a client for key -- an id, `alias/<name>`, or either one's
// ARN -- with the region and partition taken from the arguments, then
// from AWS_REGION and AWS_PARTITION, then from the ARN.
//
// The endpoint follows the AWS SDKs' own variables, AWS_ENDPOINT_URL_KMS
// and then AWS_ENDPOINT_URL, so a KMS-compatible service or a test's fake
// is named the way every other AWS tool names it.
//
// One function for every caller that names a key: `tools/relsign` and
// `halostat-ext-signer-kms` read a key the same way, and two copies of
// this would be two answers to "which region is this key in".
func NewClient(key, region, partition string) (*Client, error) {
	if key == "" {
		return nil, errors.New("no KMS key named")
	}
	if region == "" {
		region = os.Getenv("AWS_REGION")
	}
	if partition == "" {
		partition = os.Getenv("AWS_PARTITION")
	}
	if strings.HasPrefix(key, "arn:") {
		// arn:<partition>:kms:<region>:<account>:key/<id>
		if parts := strings.Split(key, ":"); len(parts) >= 6 {
			if region == "" {
				region = parts[3]
			}
			if partition == "" {
				partition = parts[1]
			}
		}
	}
	if region == "" {
		return nil, errors.New("no region: set AWS_REGION, or name the key by ARN")
	}
	endpoint := os.Getenv("AWS_ENDPOINT_URL_KMS")
	if endpoint == "" {
		endpoint = os.Getenv("AWS_ENDPOINT_URL")
	}
	return &Client{KeyID: key, Region: region, Partition: partition, Endpoint: endpoint}, nil
}
