// Command relsign writes, and checks, SPEC 4.3's detached signature per
// release artifact, with a key held in AWS KMS.
//
// It runs after `make dist` has written dist/SHA256SUMS and, in the
// release this is for, after the two builders in release.yml have held
// that manifest equal and the attestation has named it. It is driven by
// an operator from a workstation rather than by the workflow, because
// the one thing a detached signature can say that the keyless
// attestation does not is that a person with the key looked first. Three
// subcommands:
//
//	relsign pubkey -key alias/halostat-release -region <region> > halostat-release.pub
//	relsign pubkey -pq -key alias/halostat-release-mldsa87 -region <region> > halostat-release-mldsa87.pub
//	relsign sign   -dist dist -key alias/halostat-release -pub halostat-release.pub \
//	               -pq-key alias/halostat-release-mldsa87 -pq-pub halostat-release-mldsa87.pub
//	relsign verify -dist dist -pub halostat-release.pub -pq-pub halostat-release-mldsa87.pub
//
// # What is signed
//
// Each artifact's SHA-384 digest, and the SHA-384 digest of the manifest
// itself. A signature goes beside its file as `<name>.sig`, ASN.1 DER,
// which is the form a tool an operator already has reads:
//
//	openssl dgst -sha384 -verify halostat-release.pub -signature SHA256SUMS.sig SHA256SUMS
//
// KMS signs the digest and never sees the artifact, and openssl hashes
// the artifact and checks the digest, so the two agree by construction
// -- which is why `verify` here is for the operator and the tests, and an
// air-gapped site needs nothing from this repository but the public key.
// TestSignWritesASignaturePerArtifactAndOneForTheManifestThatVerifyAccepts
// runs that openssl command over what `sign` wrote, wherever an openssl
// is on the path, because a command in a release note is a claim.
//
// SHA-384 because the key is ECC_NIST_P384 and KMS signs ECDSA_SHA_384
// with it and nothing else (internal/awskms says why the key is P-384
// only). The manifest is still SHA256SUMS, and still checked line by
// line with SHA-256: it is what `sha256sum -c` reads and what
// release.yml's two builders compare, and changing it is a separate
// question from the signature. So an artifact is read once and hashed
// both ways -- the SHA-256 held to its line, the SHA-384 of the very
// same bytes signed -- which means the digest that is signed is never
// taken from a second read that could see a different file. Before
// December 2026 the signature was over the manifest line's SHA-256
// itself; a signature made that way does not verify here, and the
// P-256 public key that made them is refused by name.
//
// # It signs what it verified and nothing else
//
// `sign` refuses before the first KMS call if any file the manifest
// names is missing or does not match its line, if the manifest lists
// nothing, if a `.sig` already exists, or if the key KMS holds is not
// the one in `-pub`. The last is the important one. The public key file
// is what every operator verifies against, and a release signed with a
// key whose public half is not the committed one is a release nobody
// can check. `-pub` is required for that reason: there is no mode in
// which the tool picks a key and reports what it was afterwards.
//
// The signatures are not listed in the manifest -- they are made after
// it, over it -- and `make dist` removes any that are lying about before
// it sums the directory, so a stale `.sig` cannot become a line in a
// fresh manifest.
//
// # The ML-DSA-87 half
//
// Since DIVERGENCE 5.807 a release is signed twice: the P-384 `.sig`
// above, and `<name>.mldsa87.sig` beside it, ML-DSA-87 by a second KMS
// key (`ML_DSA_87`, `alias/halostat-release-mldsa87`), over the same
// files and the manifest. It is pure ML-DSA with an empty context over
// the file itself -- not over a digest -- which is the form OpenSSL 3.5
// and later check with nothing from this repository:
//
//	openssl pkeyutl -verify -pubin -inkey halostat-release-mldsa87.pub -rawin \
//	    -in SHA256SUMS -sigfile SHA256SUMS.mldsa87.sig
//
// KMS takes at most 4 KB of message, and an archive is megabytes, so the
// file never goes to KMS: relsign computes μ, FIPS 204's 64-byte message
// representative, and KMS signs that with MessageType EXTERNAL_MU, which
// makes the signature RAW would have made over the whole file
// (internal/pki.MLDSAMu says how). μ is taken in the same read as the
// file's SHA-256 and SHA-384, so the bytes checked against the manifest
// are the bytes the ML-DSA half covers, as they are for the P-384 half.
// KMS's answer to a μ cannot be checked over μ -- Go verifies ML-DSA over
// a message -- so the file is read again and the signature checked over
// it before it is written; a file that changed between the two reads is
// a signature that does not verify, and is refused, not written.
//
// Both halves are separate files, rather than one file holding both,
// because each is then the plain form its own OpenSSL command reads.
// Given -pq-pub, `verify` requires the ML-DSA-87 half of every signature
// it checks as well as the P-384 one, and refuses a set missing either;
// without it, it checks the P-384 half alone and says so in its summary.
// `sign` holds both KMS keys to their committed files before its first
// Sign call, and takes -pq-key and -pq-pub together or not at all.
package main

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/halostat/halostat/internal/awskms"
	"github.com/halostat/halostat/internal/pki"
)

// manifestName is what `make dist` writes and release.yml publishes.
const manifestName = "SHA256SUMS"

// pqSuffix names a file's ML-DSA-87 signature, beside its P-384 `.sig`.
// It ends in `.sig` so that `make dist`'s `rm -f dist/*.sig` takes it
// with the others, and the manifest's refusal of any `.sig` name covers it.
const pqSuffix = ".mldsa87.sig"

// publishedPatterns are the manifest entries a GitHub release carries:
// the archives and their SBOMs. The bare binaries are in the manifest and
// not in the release. release.yml's publish job uploads by these same
// globs, and TestThePublishedSetIsWhatTheWorkflowUploads holds the two
// together, because a release that carried a file this list did not name
// would be published with that file unchecked.
var publishedPatterns = []string{"halostat-*.tar.gz", "halostat-*.zip", "halostat-*.cdx.json"}

// published reports whether a manifest entry is one a release carries.
func published(name string) bool {
	for _, p := range publishedPatterns {
		if ok, _ := filepath.Match(p, name); ok {
			return true
		}
	}
	return false
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	var err error
	switch os.Args[1] {
	case "sign":
		err = signCmd(ctx, os.Args[2:], os.Stdout)
	case "verify":
		err = verifyCmd(os.Args[2:], os.Stdout)
	case "pubkey":
		err = pubkeyCmd(ctx, os.Args[2:], os.Stdout, os.Stderr)
	case "-h", "--help", "help":
		usage()
		return
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "relsign:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, "usage:\n"+
		"  relsign pubkey [-pq] -key <id|alias|arn> [-region r]      print the key's public half as PEM (-pq: an ML_DSA_87 key)\n"+
		"  relsign sign   -dist dist -key <id|alias|arn> -pub file   sign every artifact in dist/SHA256SUMS, and the manifest\n"+
		"                 [-pq-key <id|alias|arn> -pq-pub file]      and with the ML-DSA-87 key as well\n"+
		"  relsign verify -dist dist -pub file [-pq-pub file]        check every artifact and signature in dist/\n"+
		"  relsign verify -published -dist dir -pub file [-pq-pub f] check a downloaded release: its archives, SBOMs and signatures\n"+
		"\n"+
		"The region is -region, else AWS_REGION, else the region in an ARN key.\n"+
		"Credentials are AWS_ACCESS_KEY_ID and friends in the environment, an\n"+
		"instance role, or a web identity; on a workstation, run\n"+
		"`aws configure export-credentials --format env` after `aws sso login`.\n")
}

// kmsFlags are the flags the two subcommands that reach KMS share.
type kmsFlags struct {
	key, region, partition string
}

func (k *kmsFlags) bind(fs *flag.FlagSet) {
	fs.StringVar(&k.key, "key", "", "the KMS key: an id, alias/<name>, or either one's ARN")
	fs.StringVar(&k.region, "region", "", "the key's region; defaults to AWS_REGION, then to the region in an ARN")
	fs.StringVar(&k.partition, "partition", "", "aws, aws-us-gov or aws-cn; defaults to AWS_PARTITION, then to the partition in an ARN")
}

func (k *kmsFlags) client() (*awskms.Client, error) {
	if k.key == "" {
		return nil, errors.New("-key is required")
	}
	c, err := awskms.NewClient(k.key, k.region, k.partition)
	if err != nil {
		return nil, fmt.Errorf("%w (or give -region)", err)
	}
	return c, nil
}

func pubkeyCmd(ctx context.Context, args []string, out, log io.Writer) error {
	fs := flag.NewFlagSet("pubkey", flag.ContinueOnError)
	var k kmsFlags
	k.bind(fs)
	pq := fs.Bool("pq", false, "the key is the ML_DSA_87 one, for the ML-DSA-87 half")
	if err := fs.Parse(args); err != nil {
		return err
	}
	c, err := k.client()
	if err != nil {
		return err
	}
	// Which kind of key is asked for, rather than whichever the service
	// answers with: a P-384 key fetched with -pq, or an ML-DSA one
	// without, is refused by name, so the file written is never the
	// other half's.
	fetch := c.PublicKey
	if *pq {
		fetch = c.PQPublicKey
	}
	pub, err := fetch(ctx)
	if err != nil {
		return err
	}
	fmt.Fprintf(log, "%s\n%s %s\nfingerprint %s\n", pub.ARN, pub.Spec, pub.Usage, pub.Fingerprint())
	_, err = out.Write(pub.PEM())
	return err
}

// signer is the one thing `sign` needs from KMS, as an interface so the
// tests can sign with a local key and hold `sign` and `verify` to each
// other without a service in the way.
type signer interface {
	PublicKey(context.Context) (*awskms.PublicKey, error)
	Sign(context.Context, awskms.Digest) ([]byte, error)
}

// pqSigner is what the ML-DSA-87 half needs: the key, and a signature
// over μ. awskms.Client is both signers, one client per key.
type pqSigner interface {
	PQPublicKey(context.Context) (*awskms.PublicKey, error)
	SignMu(context.Context, []byte) ([]byte, error)
}

// pqHalf is the ML-DSA-87 key `sign` is given, and the committed file it
// must be. nil signs the P-384 half alone.
type pqHalf struct {
	pubFile string
	s       pqSigner
}

func signCmd(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("sign", flag.ContinueOnError)
	var k kmsFlags
	k.bind(fs)
	dist := fs.String("dist", "dist", "the directory holding SHA256SUMS and the artifacts it lists")
	pubFile := fs.String("pub", "", "the committed public key, PEM; the KMS key must be this one")
	pqKey := fs.String("pq-key", "", "the ML_DSA_87 KMS key for the ML-DSA-87 half; the region and partition are the P-384 key's")
	pqPubFile := fs.String("pq-pub", "", "the committed ML-DSA-87 public key, PEM; the -pq-key key must be this one")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *pubFile == "" {
		return errors.New("-pub is required: a release is verified against the committed public key, so the key that signs it must be that one")
	}
	if (*pqKey == "") != (*pqPubFile == "") {
		return errors.New("-pq-key and -pq-pub go together: the ML-DSA-87 key is held to its committed public key as the P-384 one is")
	}
	c, err := k.client()
	if err != nil {
		return err
	}
	var pq *pqHalf
	if *pqKey != "" {
		pk := k
		pk.key = *pqKey
		pc, err := pk.client()
		if err != nil {
			return err
		}
		pq = &pqHalf{pubFile: *pqPubFile, s: pc}
	}
	return sign(ctx, *dist, *pubFile, c, pq, out)
}

func sign(ctx context.Context, dist, pubFile string, s signer, pq *pqHalf, out io.Writer) error {
	expected, err := readPublicKeyFile(pubFile)
	if err != nil {
		return err
	}
	var expectedPQ *awskms.PublicKey
	if pq != nil {
		if expectedPQ, err = readPQPublicKeyFile(pq.pubFile); err != nil {
			return err
		}
	}
	entries, manifest, err := readManifest(dist)
	if err != nil {
		return err
	}
	// Everything that can be checked without the key is checked before
	// the first call that costs money or leaves a CloudTrail record.
	var pqKey *mldsa.PublicKey
	if expectedPQ != nil {
		pqKey = expectedPQ.PQ
	}
	signed, mus, err := checkFiles(dist, entries, pqKey)
	if err != nil {
		return err
	}
	suffixes := []string{".sig"}
	if pq != nil {
		suffixes = append(suffixes, pqSuffix)
	}
	for _, name := range append(names(entries), manifestName) {
		for _, suffix := range suffixes {
			if _, err := os.Lstat(filepath.Join(dist, name+suffix)); err == nil {
				return fmt.Errorf("%s%s already exists; a set signed twice is a question, not a default -- remove the .sig files to sign again", name, suffix)
			}
		}
	}

	pub, err := s.PublicKey(ctx)
	if err != nil {
		return err
	}
	if string(pub.DER) != string(expected.DER) {
		return fmt.Errorf("the KMS key %s is not the key in %s (fingerprints %s and %s); refusing to sign with a key the release cannot be verified against",
			pub.ARN, pubFile, pub.Fingerprint(), expected.Fingerprint())
	}
	// Both keys are held to their files before either signs anything, so
	// a wrong ML-DSA key is not found after a directory of P-384
	// signatures has been written that would have to be removed.
	var pqPub *awskms.PublicKey
	if pq != nil {
		if pqPub, err = pq.s.PQPublicKey(ctx); err != nil {
			return err
		}
		if string(pqPub.DER) != string(expectedPQ.DER) {
			return fmt.Errorf("the KMS key %s is not the key in %s (fingerprints %s and %s); refusing to sign with a key the release cannot be verified against",
				pqPub.ARN, pq.pubFile, pqPub.Fingerprint(), expectedPQ.Fingerprint())
		}
		fmt.Fprintf(out, "signing %d artifacts and %s with %s (%s) and %s (%s)\n", len(entries), manifestName,
			pub.ARN, pub.Fingerprint(), pqPub.ARN, pqPub.Fingerprint())
	} else {
		fmt.Fprintf(out, "signing %d artifacts and %s with %s (%s), P-384 alone\n", len(entries), manifestName, pub.ARN, pub.Fingerprint())
	}

	for i, e := range entries {
		if err := signOne(ctx, dist, e.name, signed[i], s, pub.Key); err != nil {
			return err
		}
		if pq != nil {
			if err := signOnePQ(ctx, dist, e.name, mus[i], nil, pq.s, pqPub.PQ); err != nil {
				return err
			}
		}
		fmt.Fprintf(out, "  %s\n", sigNames(e.name, pq != nil))
	}
	if err := signOne(ctx, dist, manifestName, sha512.Sum384(manifest), s, pub.Key); err != nil {
		return err
	}
	if pq != nil {
		mu, err := pki.MLDSAMu(pqPub.PQ, manifest)
		if err != nil {
			return err
		}
		if err := signOnePQ(ctx, dist, manifestName, mu, manifest, pq.s, pqPub.PQ); err != nil {
			return err
		}
	}
	fmt.Fprintf(out, "  %s\n", sigNames(manifestName, pq != nil))
	return nil
}

func names(entries []entry) []string {
	out := make([]string, len(entries))
	for i, e := range entries {
		out[i] = e.name
	}
	return out
}

func sigNames(name string, pq bool) string {
	if pq {
		return name + ".sig " + name + pqSuffix
	}
	return name + ".sig"
}

// signOne signs one digest and writes the signature, after checking it
// against the public key a second time. awskms.Client already does, but
// `sign` takes any signer and the file on disk is the claim; a test
// signer that lies must not produce one.
func signOne(ctx context.Context, dist, name string, digest awskms.Digest, s signer, pub *ecdsa.PublicKey) error {
	der, err := s.Sign(ctx, digest)
	if err != nil {
		return fmt.Errorf("signing %s: %w", name, err)
	}
	if !ecdsa.VerifyASN1(pub, digest[:], der) {
		return fmt.Errorf("signing %s: the signature does not verify against the public key; not written", name)
	}
	return writeNew(filepath.Join(dist, name+".sig"), der)
}

// signOnePQ asks for the ML-DSA-87 signature over μ and writes it once
// it verifies over the file. message is the file's bytes when the caller
// holds them (the manifest); otherwise the file is read again here,
// because nothing verifies an ML-DSA signature over μ and the signature
// is not written unchecked. A file that changed since μ was taken from it
// fails that check, so what is written is only ever a signature over the
// bytes that matched the manifest.
func signOnePQ(ctx context.Context, dist, name string, mu, message []byte, s pqSigner, pub *mldsa.PublicKey) error {
	sig, err := s.SignMu(ctx, mu)
	if err != nil {
		return fmt.Errorf("signing %s with ML-DSA-87: %w", name, err)
	}
	if message == nil {
		if message, err = os.ReadFile(filepath.Join(dist, name)); err != nil {
			return fmt.Errorf("signing %s with ML-DSA-87: reading it again to check the signature: %w", name, err)
		}
	}
	if err := mldsa.Verify(pub, message, sig, nil); err != nil {
		return fmt.Errorf("signing %s: the ML-DSA-87 signature does not verify over the file against the public key; not written", name)
	}
	return writeNew(filepath.Join(dist, name+pqSuffix), sig)
}

// writeNew writes a signature file that must not already exist.
func writeNew(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func verifyCmd(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	dist := fs.String("dist", "dist", "the directory holding SHA256SUMS, the artifacts and the .sig files")
	pubFile := fs.String("pub", "", "the public key, PEM")
	pqPubFile := fs.String("pq-pub", "", "the ML-DSA-87 public key, PEM; given, every "+pqSuffix+" is required and checked too")
	pub := fs.Bool("published", false, "check a release as published: the archives and SBOMs, not the bare binaries")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *pubFile == "" {
		return errors.New("-pub is required")
	}
	if *pub {
		return verifyPublished(*dist, *pubFile, *pqPubFile, out)
	}
	return verify(*dist, *pubFile, *pqPubFile, out)
}

// verifyKeys are the keys a verify checks against: the P-384 one always,
// the ML-DSA-87 one when -pq-pub names it.
type verifyKeys struct {
	ec, pq         *awskms.PublicKey
	ecFile, pqFile string
}

func readVerifyKeys(pubFile, pqPubFile string) (*verifyKeys, error) {
	ec, err := readPublicKeyFile(pubFile)
	if err != nil {
		return nil, err
	}
	k := &verifyKeys{ec: ec, ecFile: pubFile, pqFile: pqPubFile}
	if pqPubFile != "" {
		if k.pq, err = readPQPublicKeyFile(pqPubFile); err != nil {
			return nil, err
		}
	}
	return k, nil
}

// against says what a summary verified against, and says it when the
// ML-DSA-87 half was not checked, because "verifies" on its own would
// read as both.
func (k *verifyKeys) against() string {
	if k.pq == nil {
		return fmt.Sprintf("%s (%s); the ML-DSA-87 signatures were not checked (no -pq-pub)", k.ecFile, k.ec.Fingerprint())
	}
	return fmt.Sprintf("%s (%s) and %s (%s)", k.ecFile, k.ec.Fingerprint(), k.pqFile, k.pq.Fingerprint())
}

// check checks one file's signatures: the P-384 one over its SHA-384,
// and with an ML-DSA-87 key the ML-DSA-87 one over its bytes. Every
// problem, not the first.
func (k *verifyKeys) check(dist, name string, sum384 awskms.Digest, message []byte) []string {
	var problems []string
	if err := verifyOne(dist, name, sum384, k.ec.Key); err != nil {
		problems = append(problems, err.Error())
	}
	if k.pq != nil {
		if err := verifyOnePQ(dist, name, message, k.pq.PQ); err != nil {
			problems = append(problems, err.Error())
		}
	}
	return problems
}

// verifyPublished checks a release as GitHub serves it, downloaded into
// dist: the manifest and its signature, and every manifest entry a
// release carries (publishedPatterns), each present, matching its line,
// and signed. The bare binaries are in the manifest and not in a
// release, so their absence is not a problem; an archive's or an SBOM's
// is, and so is a bare binary's presence, since it is not checked. A file
// in dist that the manifest does not list is a problem too: a
// release carrying something nobody summed is not the release that was
// built.
//
// It is the gate `make release-publish` runs before a draft is made
// public, so that a release is never public unsigned, and never public
// with a signature missing or wrong. DIVERGENCE 5.278. With -pq-pub, as
// tools/verify-signatures.sh gives it, that is both signatures of every
// file (5.807).
func verifyPublished(dist, pubFile, pqPubFile string, out io.Writer) error {
	keys, err := readVerifyKeys(pubFile, pqPubFile)
	if err != nil {
		return err
	}
	entries, manifest, err := readManifest(dist)
	if err != nil {
		return err
	}
	problems := keys.check(dist, manifestName, sha512.Sum384(manifest), manifest)
	listed := map[string]bool{}
	checked := 0
	for _, e := range entries {
		listed[e.name] = true
		if !published(e.name) {
			continue
		}
		checked++
		sum, sum384, data, err := readForVerify(filepath.Join(dist, e.name), keys.pq != nil)
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: in the manifest and not in the release: %v", e.name, err))
			continue
		}
		if sum != e.digest {
			problems = append(problems, fmt.Sprintf("%s: digest %x, manifest says %x", e.name, sum, e.digest))
			continue
		}
		problems = append(problems, keys.check(dist, e.name, sum384, data)...)
	}
	if checked == 0 {
		problems = append(problems, "the manifest lists no archive or SBOM; there is nothing a release would carry")
	}
	files, err := os.ReadDir(dist)
	if err != nil {
		return err
	}
	for _, f := range files {
		// A signature is named for its file, so it is accounted for by
		// that file's line. Both suffixes are known whether or not this
		// check was given the ML-DSA key: an ML-DSA-87 signature is not a
		// file nobody summed.
		name := strings.TrimSuffix(f.Name(), pqSuffix)
		if name == f.Name() {
			name = strings.TrimSuffix(f.Name(), ".sig")
		}
		if name == manifestName || (listed[name] && published(name)) {
			continue
		}
		if listed[name] {
			// A bare binary, or its signature: summed, but not a file a
			// release carries, and so never checked above. Passing it
			// over let a tampered binary be published under a summed
			// name beside a correctly signed set (finding 60 of the
			// 2026-12-10 audit).
			problems = append(problems, fmt.Sprintf("%s: in the manifest but not a file a release carries (%s); "+
				"it was not checked, so it may not be published", f.Name(), strings.Join(publishedPatterns, ", ")))
			continue
		}
		problems = append(problems, fmt.Sprintf("%s: in the release and not in the manifest", f.Name()))
	}
	if len(problems) > 0 {
		sort.Strings(problems)
		return fmt.Errorf("%d problem(s) in %s:\n  %s", len(problems), dist, strings.Join(problems, "\n  "))
	}
	fmt.Fprintf(out, "%s and the %d published artifacts in %s verify against %s\n",
		manifestName, checked, dist, keys.against())
	return nil
}

// verify checks the manifest's signature, then every file against its
// line and every signature against its file. Every problem is listed
// rather than the first one stopping it, because an operator looking at
// a bad set wants to know whether it is one file or all of them.
func verify(dist, pubFile, pqPubFile string, out io.Writer) error {
	keys, err := readVerifyKeys(pubFile, pqPubFile)
	if err != nil {
		return err
	}
	entries, manifest, err := readManifest(dist)
	if err != nil {
		return err
	}
	problems := keys.check(dist, manifestName, sha512.Sum384(manifest), manifest)
	for _, e := range entries {
		sum, sum384, data, err := readForVerify(filepath.Join(dist, e.name), keys.pq != nil)
		if err != nil {
			problems = append(problems, err.Error())
			continue
		}
		if sum != e.digest {
			problems = append(problems, fmt.Sprintf("%s: digest %x, manifest says %x", e.name, sum, e.digest))
			continue
		}
		problems = append(problems, keys.check(dist, e.name, sum384, data)...)
	}
	if len(problems) > 0 {
		return fmt.Errorf("%d problem(s) in %s:\n  %s", len(problems), dist, strings.Join(problems, "\n  "))
	}
	fmt.Fprintf(out, "%s and %d artifacts in %s verify against %s\n",
		manifestName, len(entries), dist, keys.against())
	return nil
}

func verifyOne(dist, name string, digest awskms.Digest, pub *ecdsa.PublicKey) error {
	der, err := os.ReadFile(filepath.Join(dist, name+".sig"))
	if err != nil {
		return fmt.Errorf("%s: no signature: %v", name, err)
	}
	if !ecdsa.VerifyASN1(pub, digest[:], der) {
		return fmt.Errorf("%s: the signature does not verify", name)
	}
	return nil
}

func verifyOnePQ(dist, name string, message []byte, pub *mldsa.PublicKey) error {
	sig, err := os.ReadFile(filepath.Join(dist, name+pqSuffix))
	if err != nil {
		return fmt.Errorf("%s: no ML-DSA-87 signature: %v", name, err)
	}
	if err := mldsa.Verify(pub, message, sig, nil); err != nil {
		return fmt.Errorf("%s: the ML-DSA-87 signature does not verify", name)
	}
	return nil
}

func readPublicKeyFile(path string) (*awskms.PublicKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	pub, err := awskms.ParsePEM(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return pub, nil
}

func readPQPublicKeyFile(path string) (*awskms.PublicKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	pub, err := awskms.ParsePQPEM(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return pub, nil
}

// entry is one line of the manifest.
type entry struct {
	name   string
	digest [sha256.Size]byte
}

// readManifest parses dist/SHA256SUMS -- `sha256sum -c` format, two
// spaces -- and answers with its entries in the file's order and the
// bytes of the file, which are what the manifest's own signature is
// over.
//
// Strict about the shape, because a line this does not understand is a
// file that will not be signed, and a manifest an operator's
// `sha256sum -c` reads differently from this tool is two paths that must
// agree. A name with a path separator is refused: the manifest names
// files beside it, and a `../` here would be a signature written
// somewhere else.
func readManifest(dist string) ([]entry, []byte, error) {
	path := filepath.Join(dist, manifestName)
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, fmt.Errorf("%w; run make dist first", err)
	}
	var entries []entry
	seen := map[string]bool{}
	sc := bufio.NewScanner(strings.NewReader(string(data)))
	for n := 1; sc.Scan(); n++ {
		line := sc.Text()
		if line == "" {
			return nil, nil, fmt.Errorf("%s:%d: empty line", path, n)
		}
		sum, name, ok := strings.Cut(line, "  ")
		if !ok || len(sum) != sha256.Size*2 || name == "" {
			return nil, nil, fmt.Errorf("%s:%d: not `<sha256>  <name>`: %q", path, n, line)
		}
		raw, err := hex.DecodeString(sum)
		if err != nil {
			return nil, nil, fmt.Errorf("%s:%d: the digest is not hex: %q", path, n, sum)
		}
		if strings.ContainsAny(name, `/\`) || name == "." || name == ".." {
			return nil, nil, fmt.Errorf("%s:%d: %q is not a bare file name", path, n, name)
		}
		if name == manifestName || strings.HasSuffix(name, ".sig") {
			return nil, nil, fmt.Errorf("%s:%d: the manifest lists %s, which is written after it; run make dist again", path, n, name)
		}
		if seen[name] {
			return nil, nil, fmt.Errorf("%s:%d: %s is listed twice", path, n, name)
		}
		seen[name] = true
		var e entry
		copy(e.digest[:], raw)
		e.name = name
		entries = append(entries, e)
	}
	if len(entries) == 0 {
		return nil, nil, fmt.Errorf("%s lists nothing; an empty manifest would sign nothing and say it had", path)
	}
	return entries, data, nil
}

// checkFiles holds every file to its line before anything is signed,
// and reports all of the mismatches rather than the first. It answers
// with each file's SHA-384, in the entries' order, from the same read
// whose SHA-256 matched the line: that is the digest `sign` signs, so
// what is signed is exactly what was checked. Given the ML-DSA-87 key, it
// answers with each file's μ from that same read too.
func checkFiles(dist string, entries []entry, pq *mldsa.PublicKey) ([]awskms.Digest, [][]byte, error) {
	var problems []string
	signed := make([]awskms.Digest, len(entries))
	mus := make([][]byte, len(entries))
	for i, e := range entries {
		sum, sum384, mu, err := fileDigests(filepath.Join(dist, e.name), pq)
		if err != nil {
			problems = append(problems, err.Error())
			continue
		}
		if sum != e.digest {
			problems = append(problems, fmt.Sprintf("%s: digest %x, manifest says %x", e.name, sum, e.digest))
			continue
		}
		signed[i], mus[i] = sum384, mu
	}
	if len(problems) > 0 {
		sort.Strings(problems)
		return nil, nil, fmt.Errorf("refusing to sign: %d file(s) do not match %s:\n  %s",
			len(problems), manifestName, strings.Join(problems, "\n  "))
	}
	return signed, mus, nil
}

// fileDigests reads a file once and answers with its SHA-256, which the
// manifest line is checked against, its SHA-384, which the P-384
// signature is over, and, given the ML-DSA-87 key, its μ, which the
// ML-DSA-87 signature is over. One read for all three, so they can never
// be of different contents, and a streaming one, so an archive is never
// held in memory whole for `sign`.
func fileDigests(path string, pq *mldsa.PublicKey) ([sha256.Size]byte, awskms.Digest, []byte, error) {
	var sum [sha256.Size]byte
	var sum384 awskms.Digest
	f, err := os.Open(path)
	if err != nil {
		return sum, sum384, nil, err
	}
	defer f.Close()
	h256, h384 := sha256.New(), sha512.New384()
	w := []io.Writer{h256, h384}
	var mu *pki.MLDSAMuHash
	if pq != nil {
		if mu, err = pki.NewMLDSAMu(pq); err != nil {
			return sum, sum384, nil, err
		}
		w = append(w, mu)
	}
	if _, err := io.Copy(io.MultiWriter(w...), f); err != nil {
		return sum, sum384, nil, fmt.Errorf("%s: %w", path, err)
	}
	copy(sum[:], h256.Sum(nil))
	copy(sum384[:], h384.Sum(nil))
	if mu == nil {
		return sum, sum384, nil, nil
	}
	m, err := mu.Sum()
	return sum, sum384, m, err
}

// readForVerify answers with a file's SHA-256 and SHA-384 and, when the
// ML-DSA-87 half is to be checked, its bytes, which that check needs
// whole: Go verifies ML-DSA over the message, not over μ. One read either
// way, so the line and both signatures are checked against one set of
// bytes; whole only when it must be, one file at a time.
func readForVerify(path string, whole bool) ([sha256.Size]byte, awskms.Digest, []byte, error) {
	if !whole {
		sum, sum384, _, err := fileDigests(path, nil)
		return sum, sum384, nil, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return [sha256.Size]byte{}, awskms.Digest{}, nil, err
	}
	return sha256.Sum256(data), sha512.Sum384(data), data, nil
}
