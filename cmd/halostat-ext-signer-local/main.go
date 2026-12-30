// Command halostat-ext-signer-local is a reference `signer`-kind
// extension (SPEC 24.2/25.6): it signs whatever digest it is handed
// with an ECDSA key held in a local PEM file, over the same
// JSON-over-stdio protocol `halostat-ext-aws-secrets` uses for `pillar`.
//
// # What this is, and is not
//
// SPEC 25.6 exists for estates "where hub compromise must not equal
// fleet compromise": the signing key must not be something the hub, or
// the machine invoking `halostat-hub run`, holds directly. A file on disk
// next to the CLI is exactly the thing that property rules out, so this
// extension does not close that gap by itself -- it is the reference
// implementation of the *bridge*, the same role `halostat-ext-aws-secrets`
// plays for external pillar, proving the protocol carries a real
// signature end to end. Backing it with a hardware token or a cloud
// KMS is a different `handle`, not a different protocol, and is left
// to whoever has one to write against.
//
// # Configuration
//
// One environment variable, because this process is started directly
// by `halostat-hub run --sign-extension` rather than loaded from the
// fleet's signed `_ext/` cache -- there is no `ext_pillar`-shaped
// config block to read it from.
//
//	HALOSTAT_EXT_SIGNER_KEY_FILE=/path/to/signer.key halostat-hub run \
//	    --sign-extension ./halostat-ext-signer-local 'web*' test.ping
//
// The key is PKCS#8 or SEC 1 PEM, P-384 -- the same file `halostat-hub
// keys signer create` writes and `--sign-key` reads. A P-256 key, which
// it took until 5.789, is refused at start, by the same decoder nodes
// use, so that it never signs a job every node would refuse.
package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/halostat/halostat/ext"
	"github.com/halostat/halostat/internal/fileperm"
	"github.com/halostat/halostat/internal/jobsign"
	"github.com/halostat/halostat/internal/pki"
)

// Version is what the handshake and `sys.list_extensions` report.
//
// 2.0.1 reads a key file made by `keys signer create` since DIVERGENCE
// 5.801, which holds an ML-DSA-87 key after the P-384 one, and signs with
// the P-384 key: it is handed a digest, and ML-DSA signs a message. 2.0.0
// read the first PEM block alone, which is also the P-384 key, so that
// file worked there too. What 2.0.1 refuses and 2.0.0 did not is a file of
// two P-384 keys, or of a P-384 key and an ML-DSA key other than -87: 2.0.0
// signed with the first block and ignored the rest.
//
// 2.1.0 signs with the ML-DSA-87 key too (DIVERGENCE 5.806): `public_key`
// answers with it as `pq_public_key`, and `sign_mu` signs μ, FIPS 204's
// message representative, which the hub computes from the message. A
// minor rather than a major because nothing a 2.0.1 caller sent changes
// meaning; a hub older than 5.806 ignores the second key and never calls
// `sign_mu`.
// 2.1.1: on Windows a key directory or file owned by an account other than
// SYSTEM, Administrators or this one is taken over before it is restricted,
// or refused (DIVERGENCE 5.968). A patch: nothing changes where the owner
// was already trusted.
//
// 3.0.0: renamed from halite-ext-signer-local. The host names its sandbox limits in
// HALOSTAT_EXT_* and this build reads only those, so a build from before
// the rename applies none of them (DIVERGENCE 5.1007).
const Version = "3.0.0"

func main() {
	// SPEC 24.3's self-applied limits, the way every extension in this
	// tree does it (see halostat-ext-aws-secrets's own comment on why
	// this is not optional).
	ext.Confine()

	key, err := loadKey(os.Getenv("HALOSTAT_EXT_SIGNER_KEY_FILE"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "halostat-ext-signer-local:", err)
		os.Exit(1)
	}

	e := &ext.Extension{
		Name:    "signer_local",
		Version: Version,
		Kind:    ext.KindSigner,
		// Neither root nor the network declared: the key is a file
		// this process already has open, and signing a digest touches
		// nothing else.
		Functions: functions(),
		Handler:   (&handler{key: key}).handle,
	}
	if err := e.Serve(); err != nil {
		fmt.Fprintln(os.Stderr, "halostat-ext-signer-local:", err)
		os.Exit(1)
	}
}

// loadKey reads the PEM file HALOSTAT_EXT_SIGNER_KEY_FILE names.
//
// Read once at startup rather than per call: a KMS-backed signer would
// hold a client and a key identifier instead, and this extension's
// job is to prove the protocol, not to model every way a real one
// might manage its key's lifetime.
func loadKey(path string) (*jobsign.PrivateKey, error) {
	if path == "" {
		return nil, fmt.Errorf("HALOSTAT_EXT_SIGNER_KEY_FILE is not set; this extension has nothing to sign with")
	}
	// A key others can read is refused, as the node refuses a secret file
	// it would sign with (config.ReadSecretFile): with this key anyone on
	// the machine can sign what the hub will accept, and starting anyway
	// would let the one check that could have caught it pass silently. The
	// rule is the same one -- fileperm.Others, which is "any group or
	// world bit" on unix and the file's access list on Windows -- so the
	// message says what to run on whichever platform this is. A key owned by
	// another account is not refused: nothing else in the tree refuses it,
	// and what to do about it is a policy that belongs to the SPEC 25.6
	// deployment, not to this reference bridge. The stat and the read are
	// two calls, so a file made readable between them is not caught.
	others, err := fileperm.Others(path)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if len(others) > 0 {
		return nil, fmt.Errorf("%s can be read by %s; %s",
			path, strings.Join(others, ", "), fileperm.Advice(path))
	}
	pem, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	key, err := jobsign.DecodeSigningKey(pem)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return key, nil
}

func functions() []ext.Signature {
	return []ext.Signature{
		{
			Module: "signer_local", Function: "sign",
			Doc: "Sign a base64 SHA-384 digest, answering with the base64 ASN.1 DER signature.",
			Params: []ext.Param{
				{Name: "digest", Type: ext.TypeString, Required: true,
					Doc: "The base64-encoded digest to sign."},
			},
		},
		{
			Module: "signer_local", Function: "public_key",
			Doc: "Return the base64 DER SubjectPublicKeyInfo of this signer's P-384 key, and as pq_public_key its ML-DSA-87 key when the file holds one.",
		},
		{
			Module: "signer_local", Function: "sign_mu",
			Doc: "Sign a base64 64-byte ML-DSA message representative (μ, FIPS 204) with the ML-DSA-87 key, answering with the base64 signature.",
			Params: []ext.Param{
				{Name: "mu", Type: ext.TypeString, Required: true,
					Doc: "The base64-encoded μ: 64 bytes."},
			},
		},
	}
}

type handler struct {
	key *jobsign.PrivateKey
}

type signRequest struct {
	Digest string `json:"digest"`
	Mu     string `json:"mu"`
}

// handle answers `sign` and `public_key`. Neither reads call.Args: both
// take a single named field, and a bridged signer's whole point is that
// nothing about the job it is signing for reaches it -- the digest
// already stands for that, which is why `internal/extsigner` sends it
// as the request and nothing else.
func (h *handler) handle(call ext.Call) (any, error) {
	switch call.Function {
	case "sign":
		var req signRequest
		if len(call.Kwargs) > 0 {
			if err := json.Unmarshal(call.Kwargs, &req); err != nil {
				return nil, fmt.Errorf("the request is not readable: %w", err)
			}
		}
		if req.Digest == "" {
			return nil, fmt.Errorf("sign needs a digest")
		}
		digest, err := base64.StdEncoding.DecodeString(req.Digest)
		if err != nil {
			return nil, fmt.Errorf("the digest is not base64: %w", err)
		}
		// The digest of the hash this key's curve takes and nothing
		// else: SHA-384, for the P-384 key it holds (pki.SignatureHash,
		// DIVERGENCE 5.786, 5.789). ECDSA itself signs any length, truncating a
		// long one to the curve's size, so without this check the signer
		// and halostat-ext-signer-kms disagreed on what a valid request is
		// (DIVERGENCE 5.412). It was a 32-byte SHA-256 digest whatever the
		// key.
		want, err := pki.SignatureHash(h.key.EC.Curve)
		if err != nil {
			return nil, err
		}
		if len(digest) != want.Size() {
			return nil, fmt.Errorf("the digest is %d bytes; this signer's %s key signs a %d-byte %s digest",
				len(digest), h.key.EC.Curve.Params().Name, want.Size(), want)
		}
		der, err := ecdsa.SignASN1(rand.Reader, h.key.EC, digest)
		if err != nil {
			return nil, fmt.Errorf("signing: %w", err)
		}
		return map[string]any{"signature": base64.StdEncoding.EncodeToString(der)}, nil
	case "sign_mu":
		// μ, signed as it is (crypto.MLDSAMu): the signature is the pure,
		// empty-context ML-DSA-87 one over the message μ was computed
		// from. Not verified here -- this process has μ and not the
		// message -- and the hub that asked verifies it over the message.
		if h.key.PQ == nil {
			return nil, fmt.Errorf("this signer's key file holds no ML-DSA-87 key; make one with `halostat-hub keys signer create`")
		}
		var req signRequest
		if len(call.Kwargs) > 0 {
			if err := json.Unmarshal(call.Kwargs, &req); err != nil {
				return nil, fmt.Errorf("the request is not readable: %w", err)
			}
		}
		mu, err := base64.StdEncoding.DecodeString(req.Mu)
		if err != nil {
			return nil, fmt.Errorf("μ is not base64: %w", err)
		}
		if len(mu) != pki.MLDSAMuSize {
			return nil, fmt.Errorf("μ is %d bytes; ML-DSA's message representative is %d", len(mu), pki.MLDSAMuSize)
		}
		sig, err := h.key.PQ.Sign(rand.Reader, mu, crypto.MLDSAMu)
		if err != nil {
			return nil, fmt.Errorf("signing: %w", err)
		}
		return map[string]any{"signature": base64.StdEncoding.EncodeToString(sig)}, nil
	case "public_key":
		der, err := x509.MarshalPKIXPublicKey(&h.key.EC.PublicKey)
		if err != nil {
			return nil, fmt.Errorf("encoding the public key: %w", err)
		}
		out := map[string]any{"public_key": base64.StdEncoding.EncodeToString(der)}
		if h.key.PQ != nil {
			pq, err := x509.MarshalPKIXPublicKey(h.key.PQ.PublicKey())
			if err != nil {
				return nil, fmt.Errorf("encoding the ML-DSA public key: %w", err)
			}
			out["pq_public_key"] = base64.StdEncoding.EncodeToString(pq)
		}
		return out, nil
	}
	return nil, fmt.Errorf("this extension provides sign, sign_mu and public_key, not %q", call.Function)
}
