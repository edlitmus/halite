package pki

import (
	"crypto/mldsa"
	"crypto/sha3"
	"errors"
)

// MLDSAMuSize is the length of μ, FIPS 204's message representative.
const MLDSAMuSize = 64

// MLDSAMu computes μ, the 64-byte message representative that FIPS 204
// signs (section 6.2 / Algorithm 7, line 6), for pure ML-DSA with an
// empty context over message:
//
//	tr = SHAKE256(pk, 64)
//	μ  = SHAKE256(tr || 0x00 || 0x00 || message, 64)
//
// where 0x00 0x00 is M' 's prefix: the domain byte of pure ML-DSA (not
// HashML-DSA, which is 0x01 and is not what halite signs), and a context
// of length zero. A signature made over μ is byte for byte the one made
// over the message itself, which is the point: a signer that holds the
// key somewhere that will not take a long message -- AWS KMS takes 4 KB
// with MessageType RAW, and μ with EXTERNAL_MU -- produces the same
// pure, empty-context signature 5.801's rule checks with mldsa.Verify
// over the message, and nothing that verifies needs to know μ existed.
//
// Computed here because Go 1.27 signs a μ it is given
// (crypto.MLDSAMu) and has no exported function to compute one; the
// internal one is crypto/internal/fips140/mldsa's. SHAKE256 is approved
// in FIPS mode, and μ is FIPS 204's own construction, so this is the
// computation the module does, moved to the side that has the message.
//
// Not HashML-DSA (FIPS 204 section 5.4), which signs a different M' and
// whose signatures do not verify as pure ones. AWS's documentation warns
// of the same confusion.
func MLDSAMu(pub *mldsa.PublicKey, message []byte) ([]byte, error) {
	if pub == nil {
		return nil, errors.New("computing ML-DSA μ needs the public key")
	}
	if !IsMLDSA87(pub) {
		return nil, errors.New("the key is " + pub.Parameters().String() + ", and halite signs with ML-DSA-87 only")
	}
	tr := sha3.SumSHAKE256(pub.Bytes(), 64)
	h := sha3.NewSHAKE256()
	h.Write(tr)
	h.Write([]byte{0x00, 0x00})
	h.Write(message)
	mu := make([]byte, MLDSAMuSize)
	if _, err := h.Read(mu); err != nil {
		return nil, err
	}
	return mu, nil
}
