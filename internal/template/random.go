package template

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
)

// randomStream is the source the random, shuffle, random_hash, rand_str
// and gen_mac filters draw on: AES-256 in counter mode over zeros, which
// is a keystream, read eight bytes at a time.
//
// It replaced math/rand seeded with SHA-256(node ID, template path) in
// DIVERGENCE 5.799. That seed was repeatable, which SPEC 10.2.4 and 1.6
// want -- a test run and the real run must draw the same values, or a
// template that uses `random` reports a change on every run -- but
// nothing in it was secret: anybody who knew a node's ID and a template's
// path could compute every value that template would ever draw, including
// a password made with random_hash. And math/rand is not a generator
// anybody may rely on for that in any case.
//
// What keeps the property and drops the weakness is a key: the stream is
// keyed by HMAC-SHA-256 over the template's name with a seed that is
// itself derived from a secret the node or hub holds (render.UseRandomKey,
// chosen 2026-12-08). Same key, same name, same values, run after run;
// without the key, nothing to compute them from. AES-CTR and HMAC are
// approved in FIPS mode, so the stream is the same in both builds. A
// zero IV is safe because every key is used for exactly one stream.
type randomStream struct {
	ctr cipher.Stream
	buf [8]byte
}

// newRandomStream keys a stream. An empty seed, or a nondeterministic
// render, takes a fresh key from crypto/rand: a render with no seed is
// unrepeatable rather than predictable. Before 5.799 an empty seed meant
// SHA-256 of the template name alone, the most predictable value there
// was.
func newRandomStream(seed, name string, nondeterministic bool) (*randomStream, error) {
	var key [32]byte
	if nondeterministic || seed == "" {
		if _, err := rand.Read(key[:]); err != nil {
			return nil, fmt.Errorf("the template random source could not be keyed: %w", err)
		}
	} else {
		mac := hmac.New(sha256.New, []byte(seed))
		mac.Write([]byte(name))
		copy(key[:], mac.Sum(nil))
	}
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	return &randomStream{ctr: cipher.NewCTR(block, make([]byte, aes.BlockSize))}, nil
}

func (s *randomStream) uint64() uint64 {
	clear(s.buf[:])
	s.ctr.XORKeyStream(s.buf[:], s.buf[:])
	return binary.BigEndian.Uint64(s.buf[:])
}

// Intn is uniform over [0, n), by rejection: the draws above the largest
// multiple of n that fits are thrown away and drawn again, so that no
// value comes up more often than another. A plain `% n` would favour the
// low values, by an amount too small to see and large enough to matter
// for anything chosen from a set that is not a power of two.
func (s *randomStream) Intn(n int) int {
	if n <= 0 {
		return 0
	}
	bound := uint64(n)
	limit := ^uint64(0) - (^uint64(0) % bound)
	for {
		if v := s.uint64(); v < limit {
			return int(v % bound)
		}
	}
}
