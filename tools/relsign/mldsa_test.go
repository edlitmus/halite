package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/mldsa"
	"crypto/x509"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/halostat/halostat/internal/awskms"
	"github.com/halostat/halostat/internal/pki"
)

// pqLocalSigner signs μ with an ML-DSA-87 key in memory, standing in for
// the second KMS key as localSigner does for the first. Signing μ with
// crypto.MLDSAMu is what KMS's EXTERNAL_MU is documented to do, and the
// awskms live test (5.806) showed the service's answer verifying over
// the message; this holds relsign to the files it writes.
type pqLocalSigner struct {
	key   *mldsa.PrivateKey
	calls int
	// mus is every μ SignMu was asked to sign, in order.
	mus [][]byte
	// lie, when set, signs with another key.
	lie *mldsa.PrivateKey
	// during, when set, runs before SignMu answers: a file changed
	// between the read μ came from and the read that checks the answer.
	during func()
}

func newPQLocalSigner(t *testing.T) *pqLocalSigner {
	t.Helper()
	key, err := pki.GeneratePQKey()
	if err != nil {
		t.Fatal(err)
	}
	return &pqLocalSigner{key: key}
}

func (s *pqLocalSigner) PQPublicKey(context.Context) (*awskms.PublicKey, error) {
	der, err := x509.MarshalPKIXPublicKey(s.key.PublicKey())
	if err != nil {
		return nil, err
	}
	return &awskms.PublicKey{ARN: "arn:aws:kms:us-east-1:111122223333:key/local-pq", Spec: awskms.PQSpec,
		Usage: "SIGN_VERIFY", PQ: s.key.PublicKey(), DER: der}, nil
}

func (s *pqLocalSigner) SignMu(_ context.Context, mu []byte) ([]byte, error) {
	s.calls++
	s.mus = append(s.mus, bytes.Clone(mu))
	if s.during != nil {
		s.during()
	}
	key := s.key
	if s.lie != nil {
		key = s.lie
	}
	return key.Sign(nil, mu, crypto.MLDSAMu)
}

func (s *pqLocalSigner) pubFile(t *testing.T, dir string) string {
	t.Helper()
	pub, err := s.PQPublicKey(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "halostat-release-mldsa87.pub")
	if err := os.WriteFile(path, pub.PEM(), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

// signedBoth is a dist/ signed with both keys, and the two public key
// files, outside it.
type signedBoth struct {
	dist, pub, pqPub string
	s                *localSigner
	pq               *pqLocalSigner
}

func signBoth(t *testing.T, files map[string]string) signedBoth {
	t.Helper()
	b := signedBoth{dist: makeDist(t, files), s: newLocalSigner(t), pq: newPQLocalSigner(t)}
	keys := t.TempDir()
	b.pub, b.pqPub = b.s.pubFile(t, keys), b.pq.pubFile(t, keys)
	if err := sign(context.Background(), b.dist, b.pub, b.s, &pqHalf{pubFile: b.pqPub, s: b.pq}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	return b
}

// **Both halves, for every file and the manifest, and verify accepts
// them.** Each ML-DSA-87 signature is checked here over the file's own
// bytes with mldsa.Verify, not through relsign's verify, and the μ each
// was made from is held to pki.MLDSAMu over the file: the ML-DSA half
// covers the file the manifest line was checked against.
func TestSignWithBothKeysWritesBothHalvesThatVerifyAccepts(t *testing.T) {
	b := signBoth(t, threeFiles)
	if b.s.calls != 4 || b.pq.calls != 4 {
		t.Errorf("%d P-384 and %d ML-DSA-87 signatures requested, want 4 each", b.s.calls, b.pq.calls)
	}
	entries, manifest, err := readManifest(b.dist)
	if err != nil {
		t.Fatal(err)
	}
	var messages [][]byte
	for _, e := range entries {
		messages = append(messages, []byte(threeFiles[e.name]))
	}
	messages = append(messages, manifest)
	names := append(names(entries), manifestName)
	for i, name := range names {
		want, _ := pki.MLDSAMu(b.pq.key.PublicKey(), messages[i])
		if !bytes.Equal(b.pq.mus[i], want) {
			t.Errorf("%s: the μ signed is not μ of the file", name)
		}
		sig, err := os.ReadFile(filepath.Join(b.dist, name+pqSuffix))
		if err != nil {
			t.Error(err)
			continue
		}
		if err := mldsa.Verify(b.pq.key.PublicKey(), messages[i], sig, nil); err != nil {
			t.Errorf("%s%s does not verify over the file", name, pqSuffix)
		}
	}

	var out bytes.Buffer
	if err := verify(b.dist, b.pub, b.pqPub, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "SHA256SUMS and 3 artifacts") || !strings.Contains(out.String(), b.pqPub) {
		t.Errorf("the summary does not name both keys: %q", out.String())
	}
	// Without the ML-DSA key the P-384 half still verifies, and the
	// summary says the other was not checked rather than implying it.
	out.Reset()
	if err := verify(b.dist, b.pub, "", &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "the ML-DSA-87 signatures were not checked") {
		t.Errorf("a P-384-only check did not say so: %q", out.String())
	}
}

// **OpenSSL accepts the ML-DSA half** with the public key file and
// nothing of halostat's, as docs/releasing.md tells an operator to check
// it, and refuses a signature over another file. Skipped where openssl
// has no ML-DSA-87 (before 3.5; the CI runners' are older), with the
// reason, as the other OpenSSL ML-DSA checks are (5.805).
func TestTheMLDSAHalfVerifiesInOpenSSL(t *testing.T) {
	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("openssl is not on this machine, so the foreign check cannot run here")
	}
	if out, err := exec.Command(openssl, "list", "-signature-algorithms").CombinedOutput(); err != nil ||
		!strings.Contains(string(out), "ML-DSA-87") {
		first, _, _ := strings.Cut(string(out), "\n")
		t.Skipf("this openssl has no ML-DSA-87, so the foreign check cannot run here: %s", first)
	}
	b := signBoth(t, threeFiles)
	archive := "halostat-0.1.0-linux-amd64.tar.gz"
	for _, c := range []struct {
		file, sig string
		ok        bool
	}{
		{manifestName, manifestName + pqSuffix, true},
		{archive, archive + pqSuffix, true},
		{archive, manifestName + pqSuffix, false},
	} {
		out, err := exec.Command(openssl, "pkeyutl", "-verify", "-pubin", "-inkey", b.pqPub, "-rawin",
			"-in", filepath.Join(b.dist, c.file), "-sigfile", filepath.Join(b.dist, c.sig)).CombinedOutput()
		if got := err == nil && strings.Contains(string(out), "Signature Verified Successfully"); got != c.ok {
			t.Errorf("openssl pkeyutl: %s with %s: verified %v, want %v: %s", c.file, c.sig, got, c.ok, out)
		}
	}
}

// Given the ML-DSA-87 key, both verify and verify -published refuse a
// set whose ML-DSA half is missing or wrong anywhere, though every P-384
// signature is good -- the release gate checks both halves (5.807).
func TestVerifyWithTheMLDSAKeyRefusesEachFault(t *testing.T) {
	archive := "halostat-0.1.0-linux-amd64.tar.gz"
	for name, fault := range map[string]func(dist string){
		"an archive without its ML-DSA-87 signature": func(dist string) {
			os.Remove(filepath.Join(dist, archive+pqSuffix))
		},
		"a manifest without its ML-DSA-87 signature": func(dist string) {
			os.Remove(filepath.Join(dist, manifestName+pqSuffix))
		},
		"an archive carrying the manifest's ML-DSA-87 signature": func(dist string) {
			sig, _ := os.ReadFile(filepath.Join(dist, manifestName+pqSuffix))
			os.WriteFile(filepath.Join(dist, archive+pqSuffix), sig, 0o644)
		},
		"a truncated ML-DSA-87 signature": func(dist string) {
			sig, _ := os.ReadFile(filepath.Join(dist, archive+pqSuffix))
			os.WriteFile(filepath.Join(dist, archive+pqSuffix), sig[:len(sig)-1], 0o644)
		},
	} {
		t.Run(name, func(t *testing.T) {
			b := signBoth(t, map[string]string{
				archive:                               "archive",
				"halostat-0.1.0-linux-amd64.cdx.json": "sbom",
			})
			if err := verifyPublished(b.dist, b.pub, b.pqPub, &bytes.Buffer{}); err != nil {
				t.Fatalf("before the fault: %v", err)
			}
			fault(b.dist)
			if err := verify(b.dist, b.pub, b.pqPub, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "ML-DSA-87") {
				t.Errorf("verify: %v", err)
			}
			if err := verifyPublished(b.dist, b.pub, b.pqPub, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "ML-DSA-87") {
				t.Errorf("verify -published: %v", err)
			}
		})
	}
}

// A release checked without the ML-DSA key is not refused for carrying
// ML-DSA-87 signatures -- they are named for files the manifest lists --
// but one named for a file it does not list is a file nobody summed.
func TestAPublishedReleaseAccountsForItsMLDSASignatures(t *testing.T) {
	b := signBoth(t, map[string]string{"halostat-0.1.0-linux-amd64.tar.gz": "archive"})
	if err := verifyPublished(b.dist, b.pub, "", &bytes.Buffer{}); err != nil {
		t.Fatalf("a release with both halves, checked with the P-384 key: %v", err)
	}
	os.WriteFile(filepath.Join(b.dist, "halostat-0.1.0-extra.tar.gz"+pqSuffix), []byte("x"), 0o644)
	err := verifyPublished(b.dist, b.pub, "", &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "halostat-0.1.0-extra.tar.gz"+pqSuffix+": in the release and not in the manifest") {
		t.Errorf("a stray ML-DSA-87 signature gave %v", err)
	}
}

// The ML-DSA-87 KMS key is held to its committed file before either key
// signs anything, so a wrong one leaves the directory untouched.
func TestSignRefusesAnMLDSAKeyThatIsNotTheCommittedOne(t *testing.T) {
	s, pq, other := newLocalSigner(t), newPQLocalSigner(t), newPQLocalSigner(t)
	dist := makeDist(t, threeFiles)
	keys := t.TempDir()
	err := sign(context.Background(), dist, s.pubFile(t, keys), s, &pqHalf{pubFile: other.pubFile(t, keys), s: pq}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "is not the key in") {
		t.Fatalf("err = %v", err)
	}
	if s.calls != 0 || pq.calls != 0 {
		t.Errorf("%d P-384 and %d ML-DSA-87 signatures were requested with a wrong ML-DSA key", s.calls, pq.calls)
	}
	if matches, _ := filepath.Glob(filepath.Join(dist, "*.sig")); len(matches) != 0 {
		t.Errorf("signatures were written: %v", matches)
	}
}

// A P-384 key file given as the ML-DSA one is refused by what it is.
func TestSignRefusesAP384KeyFileAsTheMLDSAOne(t *testing.T) {
	s, pq := newLocalSigner(t), newPQLocalSigner(t)
	dist := makeDist(t, threeFiles)
	pub := s.pubFile(t, t.TempDir())
	err := sign(context.Background(), dist, pub, s, &pqHalf{pubFile: pub, s: pq}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "not ML-DSA") {
		t.Fatalf("err = %v", err)
	}
	if err := verify(dist, pub, pub, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "not ML-DSA") {
		t.Errorf("verify: %v", err)
	}
}

// An ML-DSA-87 signature that does not verify over the file is not
// written: a signer that answers with another key's, and a file that
// changed between the read μ was taken from and the read that checks
// the answer.
func TestSignDoesNotWriteAnMLDSASignatureThatDoesNotVerify(t *testing.T) {
	archive := "halostat-0.1.0-linux-amd64.tar.gz"
	for name, spoil := range map[string]func(dist string, pq *pqLocalSigner){
		"another key's signature": func(_ string, pq *pqLocalSigner) {
			pq.lie = newPQLocalSigner(t).key
		},
		"a file changed after μ was taken": func(dist string, pq *pqLocalSigner) {
			pq.during = func() { os.WriteFile(filepath.Join(dist, archive), []byte("changed"), 0o644) }
		},
	} {
		t.Run(name, func(t *testing.T) {
			s, pq := newLocalSigner(t), newPQLocalSigner(t)
			dist := makeDist(t, map[string]string{archive: "archive"})
			keys := t.TempDir()
			spoil(dist, pq)
			err := sign(context.Background(), dist, s.pubFile(t, keys), s, &pqHalf{pubFile: pq.pubFile(t, keys), s: pq}, &bytes.Buffer{})
			if err == nil || !strings.Contains(err.Error(), "ML-DSA-87 signature does not verify over the file against the public key; not written") {
				t.Fatalf("err = %v", err)
			}
			if matches, _ := filepath.Glob(filepath.Join(dist, "*"+pqSuffix)); len(matches) != 0 {
				t.Errorf("ML-DSA-87 signatures were written: %v", matches)
			}
		})
	}
}

// An ML-DSA-87 signature already in the directory stops a signing before
// any call, as a P-384 one does.
func TestSignRefusesWhenAnMLDSASignatureIsAlreadyThere(t *testing.T) {
	s, pq := newLocalSigner(t), newPQLocalSigner(t)
	dist := makeDist(t, threeFiles)
	keys := t.TempDir()
	os.WriteFile(filepath.Join(dist, manifestName+pqSuffix), []byte("x"), 0o644)
	err := sign(context.Background(), dist, s.pubFile(t, keys), s, &pqHalf{pubFile: pq.pubFile(t, keys), s: pq}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), manifestName+pqSuffix+" already exists") {
		t.Fatalf("err = %v", err)
	}
	if s.calls != 0 || pq.calls != 0 {
		t.Error("signatures were requested")
	}
}

// -pq-key and -pq-pub come together: a key with no file to hold it to,
// or a file with no key, is refused before any client is made.
func TestThePQFlagsGoTogether(t *testing.T) {
	for _, args := range [][]string{
		{"-key", "alias/x", "-region", "us-east-1", "-pub", "p.pub", "-pq-key", "alias/y"},
		{"-key", "alias/x", "-region", "us-east-1", "-pub", "p.pub", "-pq-pub", "q.pub"},
	} {
		err := signCmd(context.Background(), args, &bytes.Buffer{})
		if err == nil || !strings.Contains(err.Error(), "-pq-key and -pq-pub go together") {
			t.Errorf("%v: %v", args, err)
		}
	}
}
