package awskms

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"

	"github.com/halostat/halostat/internal/pki"
)

// PQSpec and PQAlgorithm are the ML-DSA key spec and signing algorithm
// this package asks for: ML-DSA-87, which CNSA 2.0 names alone, and the
// one algorithm KMS signs with for every ML-DSA key spec. KMS's
// documentation says ML_DSA_SHAKE_256 is what it signs with for
// ML_DSA_44, _65 and _87 alike, so the algorithm cannot tell the
// parameter sets apart and the key spec is what is checked
// (DIVERGENCE 5.806).
//
// Run against the service: TestLiveKMSSignsWithMLDSA, 2026-12-09, on
// beastie (FreeBSD 15.1), against alias/halostat-release-mldsa87
// (arn:aws:kms:us-west-2:499819560179:key/52ab666d-e4c0-49a1-9cd2-067c7ac54325,
// fingerprint SHA256:25339a01e3b1692a4c6b6b7df4c71c3aa74c5a77cbcf06e7fe1ec0096ba13da3).
// GetPublicKey answered ML_DSA_87 and SIGN_VERIFY; KMS signed μ of an
// 8 KiB message with EXTERNAL_MU; the 4,627-byte signature verified
// over the message here, and OpenSSL 3.5.9's `pkeyutl -verify -rawin`
// said "Signature Verified Successfully". Not seen from the service:
// any refusal (a wrong key spec, a μ of the wrong length) -- those are
// the fake's, from the documentation.
const (
	PQSpec      = "ML_DSA_87"
	PQAlgorithm = "ML_DSA_SHAKE_256"
)

// pqKeyRemedy is what to do when the key named for an ML-DSA half is
// some other kind.
const pqKeyRemedy = "the ML-DSA half is signed with an " + PQSpec + " key with usage SIGN_VERIFY: " +
	"aws kms create-key --key-spec " + PQSpec + " --key-usage SIGN_VERIFY"

// PQPublicKey fetches the public half of an ML-DSA-87 KMS key, once per
// client, and refuses any other kind by name. A Client signs with one
// key, and which of PublicKey and PQPublicKey is asked says which kind
// it is meant to be: a P-384 key asked for here is refused, as an
// ML-DSA key asked for through PublicKey is.
func (c *Client) PQPublicKey(ctx context.Context) (*PublicKey, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.pq != nil {
		return c.pq, nil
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
	if parsed.KeySpec != PQSpec {
		return nil, fmt.Errorf("kms key %s is %s: %s", c.KeyID, parsed.KeySpec, pqKeyRemedy)
	}
	pub, err := parsePQSPKI(der)
	if err != nil {
		return nil, fmt.Errorf("kms key %s (%s): %w", c.KeyID, parsed.KeySpec, err)
	}
	found := false
	for _, a := range parsed.SigningAlgorithms {
		found = found || a == PQAlgorithm
	}
	if !found {
		return nil, fmt.Errorf("kms key %s signs %v, not %s", c.KeyID, parsed.SigningAlgorithms, PQAlgorithm)
	}
	c.pq = &PublicKey{ARN: parsed.KeyID, Spec: parsed.KeySpec, Usage: parsed.KeyUsage, PQ: pub, DER: der}
	return c.pq, nil
}

// parsePQSPKI reads an ML-DSA-87 SubjectPublicKeyInfo. The key spec the
// service states is checked first; this is the check on the key itself,
// so that a key file and a service answer are held to the same thing.
func parsePQSPKI(der []byte) (*mldsa.PublicKey, error) {
	parsed, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, fmt.Errorf("not a public key in DER SubjectPublicKeyInfo form: %w", err)
	}
	pub, ok := parsed.(*mldsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("the key is %T, not ML-DSA: %s", parsed, pqKeyRemedy)
	}
	if !pki.IsMLDSA87(pub) {
		return nil, fmt.Errorf("the key is %s: %s", pub.Parameters(), pqKeyRemedy)
	}
	return pub, nil
}

// ParsePQPEM reads an ML-DSA-87 public key file, as PEM writes it, into
// the shape PQPublicKey answers with.
func ParsePQPEM(data []byte) (*PublicKey, error) {
	block, rest := pem.Decode(data)
	if block == nil {
		return nil, errors.New("not a PEM public key")
	}
	if block.Type != "PUBLIC KEY" {
		return nil, fmt.Errorf("a PEM block of type %q, not PUBLIC KEY", block.Type)
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("more than one PEM block; a public key file holds exactly one")
	}
	pub, err := parsePQSPKI(block.Bytes)
	if err != nil {
		return nil, err
	}
	return &PublicKey{PQ: pub, DER: block.Bytes, Spec: PQSpec, Usage: "SIGN_VERIFY"}, nil
}

// SignMu asks KMS for an ML-DSA-87 signature over μ, the 64-byte message
// representative pki.MLDSAMu computes, with MessageType EXTERNAL_MU. By
// KMS's documentation the signature is the one RAW would make over the
// message itself, which is what lets a message of any length be signed
// without sending it: RAW takes 4 KB.
//
// **SignMu does not verify what it returns**, unlike Sign and SignMLDSA:
// Go verifies ML-DSA over a message, and a caller of SignMu has handed
// over only μ. The caller must verify the signature over the message
// with mldsa.Verify before using it. halostat-ext-signer-kms is that
// caller, and the hub that called it verifies (cmd/halostat-hub's bridged
// signing); SignMLDSA is the call for anybody holding the message.
func (c *Client) SignMu(ctx context.Context, mu []byte) ([]byte, error) {
	if len(mu) != pki.MLDSAMuSize {
		return nil, fmt.Errorf("μ is %d bytes; ML-DSA's message representative is %d", len(mu), pki.MLDSAMuSize)
	}
	if _, err := c.PQPublicKey(ctx); err != nil {
		return nil, err
	}
	body, err := c.call(ctx, "Sign", map[string]string{
		"KeyId":            c.KeyID,
		"Message":          base64.StdEncoding.EncodeToString(mu),
		"MessageType":      "EXTERNAL_MU",
		"SigningAlgorithm": PQAlgorithm,
	})
	if err != nil {
		return nil, err
	}
	var parsed signResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, fmt.Errorf("kms Sign: the response is not readable: %w", err)
	}
	if parsed.SigningAlgorithm != "" && parsed.SigningAlgorithm != PQAlgorithm {
		return nil, fmt.Errorf("kms Sign: asked for %s and the service answered with %s",
			PQAlgorithm, parsed.SigningAlgorithm)
	}
	sig, err := base64.StdEncoding.DecodeString(parsed.Signature)
	if err != nil {
		return nil, fmt.Errorf("kms Sign: the signature is not base64: %w", err)
	}
	if want := mldsa.MLDSA87().SignatureSize(); len(sig) != want {
		return nil, fmt.Errorf("kms Sign: the signature is %d bytes, and an ML-DSA-87 one is %d", len(sig), want)
	}
	return sig, nil
}

// SignMLDSA signs message with the ML-DSA-87 key: pure ML-DSA, empty
// context, through μ and EXTERNAL_MU, so the message never goes to the
// service. The signature is verified over the message against the key's
// own public half before it is returned, as Sign verifies its own.
func (c *Client) SignMLDSA(ctx context.Context, message []byte) ([]byte, error) {
	pub, err := c.PQPublicKey(ctx)
	if err != nil {
		return nil, err
	}
	mu, err := pki.MLDSAMu(pub.PQ, message)
	if err != nil {
		return nil, err
	}
	sig, err := c.SignMu(ctx, mu)
	if err != nil {
		return nil, err
	}
	if err := mldsa.Verify(pub.PQ, message, sig, nil); err != nil {
		return nil, fmt.Errorf("kms Sign: the ML-DSA-87 signature from %s does not verify against that key's own public half; refusing to return it",
			pub.ARN)
	}
	return sig, nil
}
