// Package extsigner connects SPEC 25.6's optional detached job signing
// to the extension model of SPEC 24: the bridged `signer` extension
// that section 25.6 names as an alternative to a key held directly on
// the machine invoking `halostat-hub run`.
//
// # Why signing needs a kind of its own
//
// `internal/extpillar` bridges a `pillar`-kind extension the same way,
// and the shape here is deliberately the same: a small `Caller`
// interface a test can satisfy without a real subprocess, and a
// `Bridged` type that turns one operation into one call. What differs is
// what is being delegated. A pillar source is handed the compiling
// node's grains and the tree's pillar so far and answers with a mapping;
// a signer is handed a digest it did not choose the shape of and answers
// with a signature over exactly that digest, because a hardware token or
// a KMS signs bytes, not a `jobsign.Payload`. Package jobsign computes
// the digest so both an in-process key and a bridged one sign the
// identical thing.
package extsigner

import (
	"context"
	"crypto/ecdsa"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"

	"github.com/halostat/halostat/ext"
	"github.com/halostat/halostat/internal/pki"
)

// Caller is the part of a loaded extension this needs.
//
// An interface rather than *bridge.Process or *extension.Loaded, so a
// test can drive a signer without a subprocess -- the same reason
// internal/extpillar.Caller exists.
type Caller interface {
	Call(ctx context.Context, function string, args, kwargs any, callCtx *ext.CallContext) (json.RawMessage, error)
}

// Bridged is a signer backed by an external process.
type Bridged struct {
	// Name identifies it in an error message -- the extension's
	// executable path, since a signer extension is invoked directly
	// rather than loaded from the fleet's trusted `_ext/` cache.
	Name string
	Ext  Caller
}

// signRequest and signResponse are the "sign" function's request and
// answer. The digest is base64 rather than raw bytes because the
// protocol is JSON, and named rather than positional so a signer
// extension in any language reads it the same way `aws_secrets_manager`
// reads its own request.
type signRequest struct {
	Digest string `json:"digest"`
}

type signResponse struct {
	Signature string `json:"signature"`
}

// publicKeyResponse is `public_key`'s answer. PQPublicKey is the
// ML-DSA-87 key a signer also holds, or empty for a signer that signs the
// P-384 half alone -- every signer before DIVERGENCE 5.806, which this
// still takes.
type publicKeyResponse struct {
	PublicKey   string `json:"public_key"`
	PQPublicKey string `json:"pq_public_key,omitempty"`
}

// signMuRequest is `sign_mu`'s request: μ, the 64-byte message
// representative of FIPS 204 that pki.MLDSAMu computes, base64. A signer
// is handed μ rather than the message for the reason it is handed a
// digest rather than a job: a KMS or a token signs a short fixed-size
// input (AWS KMS's EXTERNAL_MU), and nothing about the job need reach it.
type signMuRequest struct {
	Mu string `json:"mu"`
}

// Keys is what a signer extension signs with: the P-384 key always, and
// the ML-DSA-87 key when it holds one.
type Keys struct {
	EC *ecdsa.PublicKey
	PQ *mldsa.PublicKey
}

// Sign asks the extension to sign a digest and returns the ASN.1 DER
// signature -- `jobsign.Sign`'s own return shape, decoded rather than
// left base64, so a caller treats a bridged and a local key alike from
// here on.
func (b *Bridged) Sign(ctx context.Context, digest []byte) ([]byte, error) {
	if b.Ext == nil {
		return nil, fmt.Errorf("the %q signer extension is not loaded", b.Name)
	}
	raw, err := b.Ext.Call(ctx, "sign", nil, signRequest{
		Digest: base64.StdEncoding.EncodeToString(digest),
	}, nil)
	if err != nil {
		return nil, fmt.Errorf("the %q signer extension: %w", b.Name, err)
	}
	var resp signResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, fmt.Errorf("the %q signer extension answered with something that is not readable: %w",
			b.Name, err)
	}
	if resp.Signature == "" {
		return nil, fmt.Errorf("the %q signer extension answered with no signature", b.Name)
	}
	der, err := base64.StdEncoding.DecodeString(resp.Signature)
	if err != nil {
		return nil, fmt.Errorf("the %q signer extension's signature is not base64: %w", b.Name, err)
	}
	return der, nil
}

// PublicKey asks the extension for the public half of the key it signs
// with, so an operator can put it in a node's `job_signer_keys` without
// ever having the private key leave wherever the extension keeps it.
func (b *Bridged) PublicKey(ctx context.Context) (*ecdsa.PublicKey, error) {
	keys, err := b.PublicKeys(ctx)
	if err != nil {
		return nil, err
	}
	return keys.EC, nil
}

// PublicKeys is PublicKey with the ML-DSA-87 key as well, when the
// extension holds one (DIVERGENCE 5.806). An ML-DSA key of another
// parameter set is refused by name, as everywhere else that reads one:
// a half signed with it is one every node refuses.
func (b *Bridged) PublicKeys(ctx context.Context) (*Keys, error) {
	if b.Ext == nil {
		return nil, fmt.Errorf("the %q signer extension is not loaded", b.Name)
	}
	raw, err := b.Ext.Call(ctx, "public_key", nil, nil, nil)
	if err != nil {
		return nil, fmt.Errorf("the %q signer extension: %w", b.Name, err)
	}
	var resp publicKeyResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, fmt.Errorf("the %q signer extension answered with something that is not readable: %w",
			b.Name, err)
	}
	der, err := base64.StdEncoding.DecodeString(resp.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("the %q signer extension's public key is not base64: %w", b.Name, err)
	}
	parsed, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, fmt.Errorf("the %q signer extension's public key is not DER SubjectPublicKeyInfo: %w",
			b.Name, err)
	}
	pub, ok := parsed.(*ecdsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("the %q signer extension's public key is %T and job signing is ECDSA",
			b.Name, parsed)
	}
	keys := &Keys{EC: pub}
	if resp.PQPublicKey == "" {
		return keys, nil
	}
	der, err = base64.StdEncoding.DecodeString(resp.PQPublicKey)
	if err != nil {
		return nil, fmt.Errorf("the %q signer extension's ML-DSA public key is not base64: %w", b.Name, err)
	}
	parsed, err = x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, fmt.Errorf("the %q signer extension's ML-DSA public key is not DER SubjectPublicKeyInfo: %w",
			b.Name, err)
	}
	pq, ok := parsed.(*mldsa.PublicKey)
	if !ok || !pki.IsMLDSA87(pq) {
		name := fmt.Sprintf("%T", parsed)
		if ok {
			name = pq.Parameters().String()
		}
		return nil, fmt.Errorf("the %q signer extension's second key is %s, and the second half is ML-DSA-87",
			b.Name, name)
	}
	keys.PQ = pq
	return keys, nil
}

// SignMu asks the extension to sign μ with its ML-DSA-87 key and returns
// the raw signature. **It is not verified here**: Go verifies ML-DSA over
// the message, which this does not have; the caller that computed μ from
// the message verifies (cmd/halostat-hub's signWithExtension), and must.
func (b *Bridged) SignMu(ctx context.Context, mu []byte) ([]byte, error) {
	if b.Ext == nil {
		return nil, fmt.Errorf("the %q signer extension is not loaded", b.Name)
	}
	raw, err := b.Ext.Call(ctx, "sign_mu", nil, signMuRequest{
		Mu: base64.StdEncoding.EncodeToString(mu),
	}, nil)
	if err != nil {
		return nil, fmt.Errorf("the %q signer extension: %w", b.Name, err)
	}
	var resp signResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, fmt.Errorf("the %q signer extension answered with something that is not readable: %w",
			b.Name, err)
	}
	if resp.Signature == "" {
		return nil, fmt.Errorf("the %q signer extension answered with no ML-DSA signature", b.Name)
	}
	sig, err := base64.StdEncoding.DecodeString(resp.Signature)
	if err != nil {
		return nil, fmt.Errorf("the %q signer extension's ML-DSA signature is not base64: %w", b.Name, err)
	}
	return sig, nil
}
