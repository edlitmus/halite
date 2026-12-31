package pki

import (
	"crypto"
	"crypto/elliptic"
	_ "crypto/sha256" // registers crypto.SHA256 for Hash.New
	_ "crypto/sha512" // registers crypto.SHA384
	"fmt"
)

// SignatureHash is the hash an ECDSA signature made by this build is
// taken over: SHA-384 for a P-384 key, and SHA-256 for a P-256 one, the
// pairing SPEC 7.1's table gives certificates and CNSA 1.0 requires
// (P-384 with SHA-384).
//
// One function for every signature halostat makes outside TLS and X.509 --
// jobs, tree manifests, anchor receipts, and the digest a bridged signer
// extension is handed -- because those were all SHA-256 whatever the key,
// and a P-384 key over SHA-256 is held to SHA-256's strength. They agreed
// with each other only by each hard-coding the same thing (DIVERGENCE
// 5.786). A signer and a verifier that ask this both get the same answer
// from the key alone; the signature need not say which hash it used.
func SignatureHash(curve elliptic.Curve) (crypto.Hash, error) {
	switch curve {
	case elliptic.P256():
		return crypto.SHA256, nil
	case elliptic.P384():
		return crypto.SHA384, nil
	}
	name := "an unnamed curve"
	if curve != nil && curve.Params() != nil {
		name = curve.Params().Name
	}
	return 0, fmt.Errorf("the key is on %s, and halostat signs with %s (and still verifies P-256 records)", name, ECDSAP384)
}

// SignatureDigest hashes parts, in order, with SignatureHash(curve).
func SignatureDigest(curve elliptic.Curve, parts ...[]byte) ([]byte, error) {
	h, err := SignatureHash(curve)
	if err != nil {
		return nil, err
	}
	w := h.New()
	for _, p := range parts {
		w.Write(p)
	}
	return w.Sum(nil), nil
}
