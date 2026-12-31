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
// HashML-DSA, which is 0x01 and is not what halostat signs), and a context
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
	m, err := NewMLDSAMu(pub)
	if err != nil {
		return nil, err
	}
	m.Write(message)
	return m.Sum()
}

// MLDSAMuHash computes μ over a message written to it in pieces, for a
// message too large to want in memory whole: tools/relsign takes μ of a
// release archive in the same read that takes its SHA-256 and SHA-384,
// so that the three are of one set of bytes (DIVERGENCE 5.807).
// MLDSAMu is this, written to once.
type MLDSAMuHash struct {
	h    *sha3.SHAKE
	done bool
}

// NewMLDSAMu starts μ for pub, which must be ML-DSA-87; MLDSAMu says
// what μ is.
func NewMLDSAMu(pub *mldsa.PublicKey) (*MLDSAMuHash, error) {
	if pub == nil {
		return nil, errors.New("computing ML-DSA μ needs the public key")
	}
	if !IsMLDSA87(pub) {
		return nil, errors.New("the key is " + pub.Parameters().String() + ", and halostat signs with ML-DSA-87 only")
	}
	tr := sha3.SumSHAKE256(pub.Bytes(), 64)
	h := sha3.NewSHAKE256()
	h.Write(tr)
	h.Write([]byte{0x00, 0x00})
	return &MLDSAMuHash{h: h}, nil
}

// Write adds the next piece of the message. It never fails, as a
// hash.Hash's Write does not, so that it can sit in an io.MultiWriter.
// Writing after Sum panics -- crypto/sha3's own panic, since SHAKE cannot
// absorb once it has squeezed; a guard here was taken out once breaking
// it showed nothing depended on it -- and that is what is wanted: a μ
// that silently left out the end of a file is the failure to avoid.
func (m *MLDSAMuHash) Write(p []byte) (int, error) {
	return m.h.Write(p)
}

// Sum answers with μ. Once: a second call is refused rather than
// answering with the next 64 bytes of the SHAKE stream, which would be
// a well-formed value that is not μ.
func (m *MLDSAMuHash) Sum() ([]byte, error) {
	if m.done {
		return nil, errors.New("pki: MLDSAMuHash.Sum called twice")
	}
	m.done = true
	mu := make([]byte, MLDSAMuSize)
	if _, err := m.h.Read(mu); err != nil {
		return nil, err
	}
	return mu, nil
}
