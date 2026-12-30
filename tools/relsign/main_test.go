package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/halostat/halostat/internal/awskms"
)

// localSigner signs with a key in memory, standing in for KMS so that
// `sign` and `verify` are held to each other here. The KMS client's own
// tests hold it to the service's shapes; this holds the tool to the
// files it writes and reads.
type localSigner struct {
	key   *ecdsa.PrivateKey
	calls int
	// lie, when set, returns a signature from a different key.
	lie *ecdsa.PrivateKey
	// signed is every digest Sign was asked for, in order.
	signed []awskms.Digest
}

func newLocalSigner(t *testing.T) *localSigner {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &localSigner{key: key}
}

func (s *localSigner) PublicKey(context.Context) (*awskms.PublicKey, error) {
	der, err := x509.MarshalPKIXPublicKey(&s.key.PublicKey)
	if err != nil {
		return nil, err
	}
	return &awskms.PublicKey{ARN: "arn:aws:kms:us-east-1:111122223333:key/local", Spec: "ECC_NIST_P384",
		Usage: "SIGN_VERIFY", Key: &s.key.PublicKey, DER: der}, nil
}

func (s *localSigner) Sign(_ context.Context, digest awskms.Digest) ([]byte, error) {
	s.calls++
	s.signed = append(s.signed, digest)
	key := s.key
	if s.lie != nil {
		key = s.lie
	}
	return ecdsa.SignASN1(rand.Reader, key, digest[:])
}

func (s *localSigner) pubFile(t *testing.T, dir string) string {
	t.Helper()
	pub, _ := s.PublicKey(context.Background())
	path := filepath.Join(dir, "halostat-release.pub")
	if err := os.WriteFile(path, pub.PEM(), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

// makeDist writes a dist/ with the named files and a SHA256SUMS over
// them in the form `make dist` writes: two spaces, sorted.
func makeDist(t *testing.T, files map[string]string) string {
	t.Helper()
	dist := t.TempDir()
	var names []string
	for name := range files {
		names = append(names, name)
	}
	var manifest bytes.Buffer
	for _, name := range sortedStrings(names) {
		if err := os.WriteFile(filepath.Join(dist, name), []byte(files[name]), 0o644); err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256([]byte(files[name]))
		fmt.Fprintf(&manifest, "%x  %s\n", sum, name)
	}
	if err := os.WriteFile(filepath.Join(dist, manifestName), manifest.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	return dist
}

func sortedStrings(s []string) []string {
	out := append([]string(nil), s...)
	for i := range out {
		for j := i + 1; j < len(out); j++ {
			if out[j] < out[i] {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out
}

var threeFiles = map[string]string{
	"halostat-node-linux-amd64":         "node",
	"halostat-0.1.0-linux-amd64.tar.gz": "archive",
	"halostat-0.1.0-windows-amd64.zip":  "zip",
}

func TestSignWritesASignaturePerArtifactAndOneForTheManifestThatVerifyAccepts(t *testing.T) {
	s := newLocalSigner(t)
	dist := makeDist(t, threeFiles)
	pub := s.pubFile(t, dist)

	var out bytes.Buffer
	if err := sign(context.Background(), dist, pub, s, nil, &out); err != nil {
		t.Fatal(err)
	}
	if s.calls != 4 {
		t.Errorf("%d signatures requested, want 3 artifacts + 1 manifest", s.calls)
	}
	for name := range threeFiles {
		if _, err := os.Stat(filepath.Join(dist, name+".sig")); err != nil {
			t.Error(err)
		}
	}
	if _, err := os.Stat(filepath.Join(dist, "SHA256SUMS.sig")); err != nil {
		t.Error(err)
	}
	if !strings.Contains(out.String(), "signing 3 artifacts and SHA256SUMS") {
		t.Errorf("output:\n%s", out.String())
	}

	out.Reset()
	if err := verify(dist, pub, "", &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "SHA256SUMS and 3 artifacts") {
		t.Errorf("output:\n%s", out.String())
	}

	// The promise in the release notes: openssl, with nothing from this
	// repository but the public key, accepts the manifest's signature
	// over the manifest's bytes. Checked where an openssl is present,
	// and said so where it is not, rather than silently passing.
	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Log("no openssl on the path; the openssl verification of the manifest signature was NOT run")
		return
	}
	ver, _ := exec.Command(openssl, "version").Output()
	t.Logf("checking the signatures with %s", strings.TrimSpace(string(ver)))
	cmd := exec.Command(openssl, "dgst", "-sha384", "-verify", pub,
		"-signature", filepath.Join(dist, "SHA256SUMS.sig"), filepath.Join(dist, "SHA256SUMS"))
	if res, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("openssl refused SHA256SUMS.sig: %v\n%s", err, res)
	}
	cmd = exec.Command(openssl, "dgst", "-sha384", "-verify", pub,
		"-signature", filepath.Join(dist, "halostat-node-linux-amd64.sig"), filepath.Join(dist, "halostat-node-linux-amd64"))
	if res, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("openssl refused an artifact's .sig: %v\n%s", err, res)
	}
	// And the old command no longer does: a release note still saying
	// -sha256 would tell every operator their download is bad. Checked
	// so that this test fails if the signatures quietly went back to
	// SHA-256, which the -sha384 check alone would also catch, and so
	// that the note's flag is shown to matter rather than assumed to.
	cmd = exec.Command(openssl, "dgst", "-sha256", "-verify", pub,
		"-signature", filepath.Join(dist, "SHA256SUMS.sig"), filepath.Join(dist, "SHA256SUMS"))
	if res, err := cmd.CombinedOutput(); err == nil {
		t.Fatalf("openssl dgst -sha256 accepted a signature that should be over SHA-384:\n%s", res)
	}
}

// What is signed is the SHA-384 of each artifact's bytes and of the
// manifest's -- not the SHA-256 on the manifest line, which is what was
// signed while the key was P-256. Checked against digests computed here
// rather than through verify, which shares fileDigests with sign and
// would agree with it whatever the two hashed.
func TestTheSignaturesAreOverEachFilesSHA384(t *testing.T) {
	s := newLocalSigner(t)
	dist := makeDist(t, threeFiles)
	pub := s.pubFile(t, dist)
	if err := sign(context.Background(), dist, pub, s, nil, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	entries, manifest, err := readManifest(dist)
	if err != nil {
		t.Fatal(err)
	}
	var want []awskms.Digest
	for _, e := range entries {
		want = append(want, sha512.Sum384([]byte(threeFiles[e.name])))
	}
	want = append(want, sha512.Sum384(manifest))
	if len(s.signed) != len(want) {
		t.Fatalf("%d digests signed, want %d", len(s.signed), len(want))
	}
	for i := range want {
		if s.signed[i] != want[i] {
			t.Errorf("signature %d is over %x, want the SHA-384 %x", i, s.signed[i], want[i])
		}
	}
	for _, e := range entries {
		der, _ := os.ReadFile(filepath.Join(dist, e.name+".sig"))
		d := sha512.Sum384([]byte(threeFiles[e.name]))
		if !ecdsa.VerifyASN1(&s.key.PublicKey, d[:], der) {
			t.Errorf("%s.sig does not verify over the file's SHA-384", e.name)
		}
	}
}

// The P-256 public key the project used before the flag day is refused
// by name, by sign before any KMS call and by verify, and the refusal
// says what to do. Generated here rather than read from
// contrib/keys/halostat-release.pub, so the test does not change meaning
// when that file is replaced with the P-384 key.
func TestAP256PublicKeyFileIsRefusedByName(t *testing.T) {
	s := newLocalSigner(t)
	dist := makeDist(t, threeFiles)
	old, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(&old.PublicKey)
	pub := filepath.Join(t.TempDir(), "halostat-release.pub")
	if err := os.WriteFile(pub, (&awskms.PublicKey{DER: der}).PEM(), 0o644); err != nil {
		t.Fatal(err)
	}
	check := func(what string, err error) {
		t.Helper()
		if err == nil {
			t.Fatalf("%s accepted a P-256 public key", what)
		}
		for _, want := range []string{pub, "P-256", "ECC_NIST_P384", "make release-pubkey", "contrib/keys/halostat-release.pub"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("%s: the refusal does not mention %q:\n%v", what, want, err)
			}
		}
	}
	check("sign", sign(context.Background(), dist, pub, s, nil, &bytes.Buffer{}))
	if s.calls != 0 {
		t.Error("a signature was requested with a P-256 public key named")
	}
	check("verify", verify(dist, pub, "", &bytes.Buffer{}))
	check("verify -published", verifyPublished(dist, pub, "", &bytes.Buffer{}))
}

func TestVerifyReportsEveryProblemNotTheFirst(t *testing.T) {
	s := newLocalSigner(t)
	dist := makeDist(t, threeFiles)
	pub := s.pubFile(t, dist)
	if err := sign(context.Background(), dist, pub, s, nil, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}

	// One file altered after signing, one signature altered, one
	// signature missing.
	if err := os.WriteFile(filepath.Join(dist, "halostat-node-linux-amd64"), []byte("not the node"), 0o644); err != nil {
		t.Fatal(err)
	}
	sig := filepath.Join(dist, "halostat-0.1.0-linux-amd64.tar.gz.sig")
	raw, _ := os.ReadFile(sig)
	raw[len(raw)/2] ^= 0x01
	if err := os.WriteFile(sig, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dist, "halostat-0.1.0-windows-amd64.zip.sig")); err != nil {
		t.Fatal(err)
	}

	err := verify(dist, pub, "", &bytes.Buffer{})
	if err == nil {
		t.Fatal("verify passed a set with three problems")
	}
	for _, want := range []string{"3 problem(s)",
		"halostat-node-linux-amd64: digest",
		"halostat-0.1.0-linux-amd64.tar.gz: the signature does not verify",
		"halostat-0.1.0-windows-amd64.zip: no signature"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error does not mention %q:\n%v", want, err)
		}
	}
}

func TestVerifyRefusesAManifestWhoseOwnSignatureIsWrong(t *testing.T) {
	s := newLocalSigner(t)
	dist := makeDist(t, threeFiles)
	pub := s.pubFile(t, dist)
	if err := sign(context.Background(), dist, pub, s, nil, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	// A manifest edited after signing -- a line added for a file that
	// was never built -- with every per-file signature still good.
	extra := []byte("extra")
	if err := os.WriteFile(filepath.Join(dist, "extra"), extra, 0o644); err != nil {
		t.Fatal(err)
	}
	m := filepath.Join(dist, manifestName)
	f, _ := os.OpenFile(m, os.O_APPEND|os.O_WRONLY, 0)
	fmt.Fprintf(f, "%x  extra\n", sha256.Sum256(extra))
	f.Close()

	err := verify(dist, pub, "", &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "SHA256SUMS: the signature does not verify") {
		t.Fatalf("err = %v", err)
	}
	if !strings.Contains(err.Error(), "extra: no signature") {
		t.Errorf("the unsigned extra file was not reported:\n%v", err)
	}
}

func TestSignRefusesBeforeTheFirstCallWhenAFileDoesNotMatchItsLine(t *testing.T) {
	s := newLocalSigner(t)
	dist := makeDist(t, threeFiles)
	pub := s.pubFile(t, dist)
	if err := os.WriteFile(filepath.Join(dist, "halostat-node-linux-amd64"), []byte("rebuilt"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dist, "halostat-0.1.0-windows-amd64.zip")); err != nil {
		t.Fatal(err)
	}
	err := sign(context.Background(), dist, pub, s, nil, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "refusing to sign: 2 file(s)") {
		t.Fatalf("err = %v", err)
	}
	if s.calls != 0 {
		t.Errorf("%d signatures were requested for a set that does not match its manifest", s.calls)
	}
	if matches, _ := filepath.Glob(filepath.Join(dist, "*.sig")); len(matches) != 0 {
		t.Errorf("signatures were written: %v", matches)
	}
}

func TestSignRefusesAKeyThatIsNotTheCommittedOne(t *testing.T) {
	s := newLocalSigner(t)
	other := newLocalSigner(t)
	dist := makeDist(t, threeFiles)
	pub := other.pubFile(t, dist)
	err := sign(context.Background(), dist, pub, s, nil, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "is not the key in") {
		t.Fatalf("err = %v", err)
	}
	if s.calls != 0 {
		t.Error("a signature was requested from the wrong key")
	}
}

// awskms.Client checks each signature itself; `sign` takes any signer,
// so it checks again before a file is written. A signer that answers
// with another key's signature produces no .sig.
func TestSignDoesNotWriteASignatureThatDoesNotVerify(t *testing.T) {
	s := newLocalSigner(t)
	s.lie = newLocalSigner(t).key
	dist := makeDist(t, threeFiles)
	pub := s.pubFile(t, dist)
	err := sign(context.Background(), dist, pub, s, nil, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "does not verify against the public key; not written") {
		t.Fatalf("err = %v", err)
	}
	if matches, _ := filepath.Glob(filepath.Join(dist, "*.sig")); len(matches) != 0 {
		t.Errorf("signatures were written: %v", matches)
	}
}

func TestSignRefusesToSignASetTwice(t *testing.T) {
	s := newLocalSigner(t)
	dist := makeDist(t, threeFiles)
	pub := s.pubFile(t, dist)
	if err := sign(context.Background(), dist, pub, s, nil, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	calls := s.calls
	err := sign(context.Background(), dist, pub, s, nil, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("err = %v", err)
	}
	if s.calls != calls {
		t.Error("a second signing requested signatures")
	}
}

func TestTheManifestIsReadStrictly(t *testing.T) {
	good := strings.Repeat("ab", 32)
	cases := []struct {
		name, manifest, want string
	}{
		{"one space", good + " halostat-node\n", "not `<sha256>  <name>`"},
		{"short digest", "abcd  halostat-node\n", "not `<sha256>  <name>`"},
		{"not hex", strings.Repeat("zz", 32) + "  halostat-node\n", "not hex"},
		{"a path", good + "  ../halostat-node\n", "not a bare file name"},
		{"backslash", good + "  dir\\halostat-node\n", "not a bare file name"},
		{"itself", good + "  SHA256SUMS\n", "written after it"},
		{"a signature", good + "  halostat-node.sig\n", "written after it"},
		{"twice", good + "  halostat-node\n" + good + "  halostat-node\n", "listed twice"},
		{"blank line", good + "  halostat-node\n\n", "empty line"},
		{"empty", "", "lists nothing"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dist := t.TempDir()
			if err := os.WriteFile(filepath.Join(dist, manifestName), []byte(tc.manifest), 0o644); err != nil {
				t.Fatal(err)
			}
			_, _, err := readManifest(dist)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want it to mention %q", err, tc.want)
			}
		})
	}

	// And the shape `make dist` writes is read, with the file's bytes
	// returned unchanged for the manifest's own signature.
	dist := makeDist(t, threeFiles)
	entries, raw, err := readManifest(dist)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 3 || entries[0].name != "halostat-0.1.0-linux-amd64.tar.gz" {
		t.Errorf("entries %+v", entries)
	}
	onDisk, _ := os.ReadFile(filepath.Join(dist, manifestName))
	if !bytes.Equal(raw, onDisk) {
		t.Error("the manifest bytes returned are not the file's")
	}
}

func TestTheRegionAndPartitionComeFromTheFlagTheEnvironmentOrTheARN(t *testing.T) {
	t.Setenv("AWS_REGION", "")
	t.Setenv("AWS_PARTITION", "")
	k := kmsFlags{key: "alias/halostat-release"}
	if _, err := k.client(); err == nil || !strings.Contains(err.Error(), "no region") {
		t.Errorf("alias with no region: err = %v", err)
	}
	k = kmsFlags{key: "arn:aws-us-gov:kms:us-gov-west-1:111122223333:key/abc"}
	c, err := k.client()
	if err != nil || c.Region != "us-gov-west-1" || c.Partition != "aws-us-gov" {
		t.Errorf("from ARN: %+v, %v", c, err)
	}
	t.Setenv("AWS_REGION", "eu-west-1")
	k = kmsFlags{key: "alias/halostat-release"}
	c, err = k.client()
	if err != nil || c.Region != "eu-west-1" {
		t.Errorf("from environment: %+v, %v", c, err)
	}
	k = kmsFlags{key: "alias/halostat-release", region: "ap-south-1"}
	c, err = k.client()
	if err != nil || c.Region != "ap-south-1" {
		t.Errorf("from flag: %+v, %v", c, err)
	}
	if _, err := (&kmsFlags{}).client(); err == nil {
		t.Error("no key accepted")
	}
}

func TestSignNeedsThePublicKeyFile(t *testing.T) {
	err := signCmd(context.Background(), []string{"-key", "alias/x", "-region", "us-east-1"}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "-pub is required") {
		t.Fatalf("err = %v", err)
	}
}

// release lays out a signed dist/ the way a GitHub release holds it once
// downloaded: the archives, SBOMs, SHA256SUMS and their signatures, and
// not the bare binaries or the public key.
func release(t *testing.T) (string, string, *localSigner) {
	t.Helper()
	s := newLocalSigner(t)
	files := map[string]string{
		"halostat-node-linux-amd64":             "node",
		"halostat-0.1.0-linux-amd64.tar.gz":     "archive",
		"halostat-0.1.0-linux-amd64.cdx.json":   "sbom",
		"halostat-0.1.0-windows-amd64.zip":      "zip",
		"halostat-0.1.0-windows-amd64.cdx.json": "sbom2",
	}
	dist := makeDist(t, files)
	pub := s.pubFile(t, t.TempDir())
	if err := sign(context.Background(), dist, pub, s, nil, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"halostat-node-linux-amd64", "halostat-node-linux-amd64.sig"} {
		if err := os.Remove(filepath.Join(dist, f)); err != nil {
			t.Fatal(err)
		}
	}
	return dist, pub, s
}

// A downloaded release verifies as published without its bare binaries,
// which a release does not carry. DIVERGENCE 5.278.
func TestAPublishedReleaseVerifiesWithoutTheBareBinaries(t *testing.T) {
	dist, pub, _ := release(t)
	var out bytes.Buffer
	if err := verifyPublished(dist, pub, "", &out); err != nil {
		t.Fatalf("a correctly signed release was refused: %v", err)
	}
	if !strings.Contains(out.String(), "4 published artifacts") {
		t.Errorf("the summary is %q", out.String())
	}
	// The full check still wants them, so the two modes differ only in that.
	if err := verify(dist, pub, "", &bytes.Buffer{}); err == nil {
		t.Error("the full check accepted a set missing a bare binary")
	}
}

// Every way a release could go public unsigned or wrong is refused, and
// a draft stays a draft: an archive or SBOM without its signature, an
// archive missing, a file nobody summed, a manifest whose signature is
// not over it, and a manifest with nothing a release carries.
func TestAPublishedReleaseIsRefusedForEachFault(t *testing.T) {
	for name, fault := range map[string]func(t *testing.T, dist string){
		"an unsigned archive": func(t *testing.T, dist string) {
			os.Remove(filepath.Join(dist, "halostat-0.1.0-linux-amd64.tar.gz.sig"))
		},
		"an unsigned SBOM": func(t *testing.T, dist string) {
			os.Remove(filepath.Join(dist, "halostat-0.1.0-windows-amd64.cdx.json.sig"))
		},
		"a missing archive": func(t *testing.T, dist string) {
			os.Remove(filepath.Join(dist, "halostat-0.1.0-windows-amd64.zip"))
		},
		"a file nobody summed": func(t *testing.T, dist string) {
			os.WriteFile(filepath.Join(dist, "halostat-0.1.0-extra.tar.gz"), []byte("x"), 0o644)
		},
		"an altered archive": func(t *testing.T, dist string) {
			os.WriteFile(filepath.Join(dist, "halostat-0.1.0-linux-amd64.tar.gz"), []byte("changed"), 0o644)
		},
		"an unsigned manifest": func(t *testing.T, dist string) {
			os.Remove(filepath.Join(dist, manifestName+".sig"))
		},
		// The manifest lists the bare binaries, which a release does not
		// carry, and -published skips them because they are not
		// published. A file under such a name was then neither checked
		// nor refused: a tampered binary published beside a correctly
		// signed set passed the gate (finding 60 of the 2026-12-10 audit).
		"a tampered bare binary": func(t *testing.T, dist string) {
			os.WriteFile(filepath.Join(dist, "halostat-node-linux-amd64"), []byte("tampered"), 0o755)
		},
		"a bare binary's signature alone": func(t *testing.T, dist string) {
			os.WriteFile(filepath.Join(dist, "halostat-node-linux-amd64.sig"), []byte("sig"), 0o644)
		},
	} {
		t.Run(name, func(t *testing.T) {
			dist, pub, _ := release(t)
			fault(t, dist)
			if err := verifyPublished(dist, pub, "", &bytes.Buffer{}); err == nil {
				t.Errorf("%s was accepted", name)
			}
		})
	}
	s := newLocalSigner(t)
	dist := makeDist(t, map[string]string{"halostat-node-linux-amd64": "node"})
	pub := s.pubFile(t, t.TempDir())
	if err := sign(context.Background(), dist, pub, s, nil, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	os.Remove(filepath.Join(dist, "halostat-node-linux-amd64"))
	os.Remove(filepath.Join(dist, "halostat-node-linux-amd64.sig"))
	if err := verifyPublished(dist, pub, "", &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "no archive or SBOM") {
		t.Errorf("a manifest with nothing a release carries gave %v", err)
	}
}

// What `-published` checks is what release.yml uploads. The publish job's
// `gh release create` line names its files by glob; a glob there that is
// not in publishedPatterns would be a file published unchecked.
func TestThePublishedSetIsWhatTheWorkflowUploads(t *testing.T) {
	raw, err := os.ReadFile("../../.github/workflows/release.yml")
	if err != nil {
		t.Fatal(err)
	}
	var globs []string
	lines := strings.Split(string(raw), "\n")
	for i, line := range lines {
		if !strings.Contains(line, "gh release create") {
			continue
		}
		for _, l := range lines[i:] {
			for _, f := range strings.Fields(l) {
				if strings.HasPrefix(f, "dist/") && f != "dist/"+manifestName {
					globs = append(globs, strings.TrimPrefix(f, "dist/"))
				}
			}
			if !strings.HasSuffix(strings.TrimSpace(l), "\\") {
				break
			}
		}
	}
	if len(globs) == 0 {
		t.Fatal("found no files on release.yml's `gh release create`; this check has stopped checking")
	}
	if strings.Join(sortedStrings(globs), " ") != strings.Join(sortedStrings(publishedPatterns), " ") {
		t.Errorf("release.yml uploads %v; relsign verify -published checks %v", globs, publishedPatterns)
	}
}
