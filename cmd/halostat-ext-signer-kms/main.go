// Command halostat-ext-signer-kms is a `signer`-kind extension (SPEC
// 24.2/25.6) that signs with an asymmetric key held in AWS KMS: the
// signer section 25.6 names, "a bridged `signer` extension backed by a
// KMS". The private key never leaves the service, so neither the hub nor
// the machine running `halostat-hub run` holds anything that can sign a
// job; what an operator holds is permission to ask KMS for a signature,
// and every signature is a CloudTrail record.
//
// It speaks the protocol `halostat-ext-signer-local` does -- `sign` a
// base64 digest, `public_key` as base64 DER -- so
// internal/extsigner and `--sign-extension` take it without change. The
// KMS half is internal/awskms, the client release signing uses, which
// verifies every signature against the key's own public half before it
// is returned.
//
// # Configuration
//
// Environment variables, because this process is started directly by
// `halostat-hub run --sign-extension`, which hands it the operator's own
// environment:
//
//	HALOSTAT_EXT_SIGNER_KMS_KEY     the key: an id, alias/<name>, or an ARN
//	HALOSTAT_EXT_SIGNER_KMS_PQ_KEY  optional: an ML_DSA_87 key, for the
//	                              ML-DSA-87 half (DIVERGENCE 5.806)
//	AWS_REGION                 the key's region, unless the key is an ARN
//	AWS_ACCESS_KEY_ID, ...     credentials, as awsauth reads them: the
//	                           environment, a container's, or an instance role
//
//	HALOSTAT_EXT_SIGNER_KMS_KEY=alias/halostat-jobs AWS_REGION=us-west-2 \
//	    halostat-hub run --sign-extension ./halostat-ext-signer-kms 'web*' test.ping
//
// The key is ECC_NIST_P384 with usage SIGN_VERIFY, and the digest it
// signs is SHA-384, 48 bytes: KMS pairs that curve with ECDSA_SHA_384
// only, and the hub hands a bridged signer the digest
// pki.SignatureHash names for the key's curve (jobsign.Digest), which for
// P-384 is SHA-384. So the hub reads the curve from `public_key`, hashes
// to match, and this answers. A P-256 key -- what this extension took
// until December 2026 -- is refused by name when the extension starts,
// with what to do about it; internal/awskms says why there is no
// transition.
//
// # The ML-DSA-87 half
//
// With HALOSTAT_EXT_SIGNER_KMS_PQ_KEY naming an ML_DSA_87 SIGN_VERIFY key,
// `public_key` answers with that key as `pq_public_key` too, and
// `sign_mu` signs μ -- the 64-byte message representative of FIPS 204,
// which the hub computes from the message -- with KMS's EXTERNAL_MU, so
// the job never reaches the service. Two KMS keys rather than one because
// KMS keys are one algorithm each; the hub pairs them, and the operator
// gives the two `job_signer_keys` lines one name, as `keys signer create`
// does for a key file. Without the variable this signs the P-384 half
// alone, as 2.1.0 did, and a node that trusts any ML-DSA-87 key refuses
// that.
package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/halostat/halostat/ext"
	"github.com/halostat/halostat/internal/awskms"
)

// Version is what the handshake and `sys.list_extensions` report. It is
// also what a pin names, so it changes when behaviour does -- including
// behaviour that arrives through a package this extension links, which
// is how 1.0.1 came about: internal/awsauth began refusing a `region`
// that is not a region name before it builds the STS host (DIVERGENCE
// 5.324), so a configuration that used to send a signed AssumeRole call
// somewhere now fails before it is sent.
//
// 2.0.0 is the P-384 flag day: a P-256 key that 1.0.3 served now stops
// the extension at startup, and `sign` takes a 48-byte SHA-384 digest
// where it took a 32-byte SHA-256 one. A pin on 1.0.3 must not silently
// take that, hence the major.
//
// 2.1.0: built for FIPS mode, or run with AWS_USE_FIPS_ENDPOINT=true, it
// signs through kms-fips and exchanges credentials with sts-fips, and its
// TLS connections offer only the approved groups (DIVERGENCE 5.796).
//
// 2.2.0: HALOSTAT_EXT_SIGNER_KMS_PQ_KEY and `sign_mu`, the ML-DSA-87 half
// (DIVERGENCE 5.806). Minor: without the variable it behaves as 2.1.0.
// 2.2.1: on Windows a key directory or file owned by an account other than
// SYSTEM, Administrators or this one is taken over before it is restricted,
// or refused (DIVERGENCE 5.968). A patch: nothing changes where the owner
// was already trusted.
//
// 3.0.0: renamed from halite-ext-signer-kms. The host names its sandbox limits in
// HALOSTAT_EXT_* and this build reads only those, so a build from before
// the rename applies none of them (DIVERGENCE 5.1007).
const Version = "3.0.0"

// callTimeout bounds one call to KMS. A `run` waits on it, so a service
// that does not answer should fail the submission in seconds rather
// than hold the operator's terminal.
const callTimeout = 30 * time.Second

// kmsKey is what the handler needs from the client: a seam for the unit
// tests, which sign with a local key instead of a service.
type kmsKey interface {
	Sign(ctx context.Context, digest awskms.Digest) ([]byte, error)
	PublicKey(ctx context.Context) (*awskms.PublicKey, error)
}

// kmsPQKey is the same seam for the ML-DSA-87 key.
type kmsPQKey interface {
	SignMu(ctx context.Context, mu []byte) ([]byte, error)
	PQPublicKey(ctx context.Context) (*awskms.PublicKey, error)
}

func main() {
	// SPEC 24.3's self-applied limits, as every extension in this tree
	// applies them.
	ext.Confine()

	client, err := newKey(os.Getenv("HALOSTAT_EXT_SIGNER_KMS_KEY"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "halostat-ext-signer-kms:", err)
		os.Exit(1)
	}
	h := &handler{key: client}
	if name := os.Getenv("HALOSTAT_EXT_SIGNER_KMS_PQ_KEY"); name != "" {
		pq, err := newPQKey(name)
		if err != nil {
			fmt.Fprintln(os.Stderr, "halostat-ext-signer-kms:", err)
			os.Exit(1)
		}
		h.pq = pq
	}

	e := &ext.Extension{
		Name:      "signer_kms",
		Version:   Version,
		Kind:      ext.KindSigner,
		Declares:  []string{"network"},
		Functions: functions(),
		Handler:   h.handle,
	}
	if err := e.Serve(); err != nil {
		fmt.Fprintln(os.Stderr, "halostat-ext-signer-kms:", err)
		os.Exit(1)
	}
}

// newKey builds the client and asks KMS for the key's public half before
// serving anything, so a key that does not exist, cannot sign, or is on
// the wrong curve is an error at startup, naming the key, rather than a
// failed signature after the operator has typed a whole command.
func newKey(name string) (*awskms.Client, error) {
	if name == "" {
		return nil, fmt.Errorf("HALOSTAT_EXT_SIGNER_KMS_KEY is not set; this extension has no key to sign with")
	}
	client, err := awskms.NewClient(name, "", "")
	if err != nil {
		return nil, fmt.Errorf("HALOSTAT_EXT_SIGNER_KMS_KEY=%s: %w", name, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), callTimeout)
	defer cancel()
	if _, err := client.PublicKey(ctx); err != nil {
		return nil, err
	}
	return client, nil
}

// newPQKey is newKey for the ML-DSA-87 key: asked for its public half at
// start, so a key of the wrong kind is refused before anything is signed.
func newPQKey(name string) (*awskms.Client, error) {
	client, err := awskms.NewClient(name, "", "")
	if err != nil {
		return nil, fmt.Errorf("HALOSTAT_EXT_SIGNER_KMS_PQ_KEY=%s: %w", name, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), callTimeout)
	defer cancel()
	if _, err := client.PQPublicKey(ctx); err != nil {
		return nil, fmt.Errorf("HALOSTAT_EXT_SIGNER_KMS_PQ_KEY=%s: %w", name, err)
	}
	return client, nil
}

func functions() []ext.Signature {
	return []ext.Signature{
		{
			Module: "signer_kms", Function: "sign",
			Doc: "Sign a base64 SHA-384 digest with the KMS key (ECC_NIST_P384, ECDSA_SHA_384), answering with the base64 ASN.1 DER signature.",
			Params: []ext.Param{
				{Name: "digest", Type: ext.TypeString, Required: true,
					Doc: "The base64-encoded SHA-384 digest to sign: 48 bytes."},
			},
		},
		{
			Module: "signer_kms", Function: "public_key",
			Doc: "Return the base64 DER SubjectPublicKeyInfo of the KMS key's public half, and as pq_public_key the ML-DSA-87 key's when HALOSTAT_EXT_SIGNER_KMS_PQ_KEY names one.",
		},
		{
			Module: "signer_kms", Function: "sign_mu",
			Doc: "Sign a base64 64-byte ML-DSA message representative (μ, FIPS 204) with the ML_DSA_87 KMS key (EXTERNAL_MU), answering with the base64 signature.",
			Params: []ext.Param{
				{Name: "mu", Type: ext.TypeString, Required: true,
					Doc: "The base64-encoded μ: 64 bytes."},
			},
		},
	}
}

type handler struct {
	key kmsKey
	// pq is the ML-DSA-87 key, or nil without HALOSTAT_EXT_SIGNER_KMS_PQ_KEY.
	pq kmsPQKey
}

type signRequest struct {
	Digest string `json:"digest"`
	Mu     string `json:"mu"`
}

// handle answers `sign` and `public_key`, as halostat-ext-signer-local
// does. A digest that is not 48 bytes is refused here rather than sent:
// KMS would refuse it too, by its API reference, but with a message
// about the service's API rather than about the job. A 32-byte digest is
// the one a hub hashing for a P-256 key would send, so the refusal names
// SHA-256 when that is the length.
func (h *handler) handle(call ext.Call) (any, error) {
	ctx, cancel := context.WithTimeout(context.Background(), callTimeout)
	defer cancel()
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
		raw, err := base64.StdEncoding.DecodeString(req.Digest)
		if err != nil {
			return nil, fmt.Errorf("the digest is not base64: %w", err)
		}
		if len(raw) != awskms.DigestSize {
			hint := ""
			if len(raw) == 32 {
				hint = " (32 bytes is a SHA-256 digest, which a hub sends for a P-256 key; this key is P-384)"
			}
			return nil, fmt.Errorf("the digest is %d bytes; this signer signs a %d-byte SHA-384 digest%s",
				len(raw), awskms.DigestSize, hint)
		}
		var digest awskms.Digest
		copy(digest[:], raw)
		der, err := h.key.Sign(ctx, digest)
		if err != nil {
			return nil, err
		}
		return map[string]any{"signature": base64.StdEncoding.EncodeToString(der)}, nil
	case "sign_mu":
		// Not verified here: KMS signed μ, and Go verifies ML-DSA over the
		// message, which the hub has and this does not. The hub verifies.
		if h.pq == nil {
			return nil, fmt.Errorf("HALOSTAT_EXT_SIGNER_KMS_PQ_KEY is not set, so this signer has no ML-DSA-87 key")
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
		sig, err := h.pq.SignMu(ctx, mu)
		if err != nil {
			return nil, err
		}
		return map[string]any{"signature": base64.StdEncoding.EncodeToString(sig)}, nil
	case "public_key":
		pub, err := h.key.PublicKey(ctx)
		if err != nil {
			return nil, err
		}
		out := map[string]any{"public_key": base64.StdEncoding.EncodeToString(pub.DER)}
		if h.pq != nil {
			pq, err := h.pq.PQPublicKey(ctx)
			if err != nil {
				return nil, err
			}
			out["pq_public_key"] = base64.StdEncoding.EncodeToString(pq.DER)
		}
		return out, nil
	}
	return nil, fmt.Errorf("this extension provides sign, sign_mu and public_key, not %q", call.Function)
}
