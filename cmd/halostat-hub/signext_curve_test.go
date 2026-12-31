package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/fileperm"
	"github.com/halostat/halostat/internal/jobsign"
	"github.com/halostat/halostat/internal/treesign"
)

// **`--sign-extension` hands a signer the digest its own key takes**
// (DIVERGENCE 5.786). The hub asks the extension for its public key and
// then hashes for that key's curve: SHA-384 for P-384. It handed every
// signer 32 bytes of SHA-256, so a P-384 signer's job signatures were
// SHA-256 ones. Driven through the real reference extension, with a job
// and a tree manifest each checked by the node's own verifier.
func TestTheSignerExtensionIsHandedItsCurvesDigest(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the reference signer extension")
	}
	dir := t.TempDir()
	exe := filepath.Join(dir, "signer-local")
	if runtime.GOOS == "windows" {
		exe += ".exe"
	}
	build := exec.Command("go", "build", "-o", exe, "../halostat-ext-signer-local")
	build.Stderr = os.Stderr
	if err := build.Run(); err != nil {
		t.Fatalf("building the reference extension: %v", err)
	}
	// P-384 alone since 5.789: the reference extension refuses a P-256
	// key at start (internal/extsigner holds that).
	for _, curve := range []elliptic.Curve{elliptic.P384()} {
		t.Run(curve.Params().Name, func(t *testing.T) {
			key, err := ecdsa.GenerateKey(curve, rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			pemBytes, err := jobsign.EncodePrivateKey(&jobsign.PrivateKey{EC: key})
			if err != nil {
				t.Fatal(err)
			}
			keyPath := filepath.Join(t.TempDir(), "signer.key")
			if err := fileperm.WriteFile(keyPath, pemBytes, 0o600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("HALOSTAT_EXT_SIGNER_KEY_FILE", keyPath)
			trusted := []jobsign.SignerKey{{Name: "ops", Key: &key.PublicKey}}
			ctx := context.Background()

			p := jobsign.Payload{JID: "20261204000000000000", Target: "web*", TargetKind: "glob",
				Fun: "test.ping", Env: "base", Expires: time.Now().Add(time.Minute)}
			sigs, err := signWithExtension(ctx, exe, []signItem{{
				digest:  func(c elliptic.Curve) ([]byte, error) { return jobsign.Digest(c, p) },
				message: jobsign.Canonical(p),
			}})
			if err != nil {
				t.Fatal(err)
			}
			if sigs[0].pq != nil {
				t.Fatal("a P-384 key file produced an ML-DSA half")
			}
			if _, err := jobsign.Verify(trusted, p, sigs[0].join(" ")); err != nil {
				t.Errorf("a node would refuse the job: %v", err)
			}

			raw := []byte(`{"schema":"halite-tree-v1","files":[]}` + "\n")
			sigs, err = signWithExtension(ctx, exe, []signItem{{
				digest:  func(c elliptic.Curve) ([]byte, error) { return treesign.Digest(c, raw) },
				message: treesign.PQMessage(raw),
			}})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := treesign.Verify(trusted, raw, []byte(sigs[0].join("\n")+"\n")); err != nil {
				t.Errorf("a node would refuse the manifest: %v", err)
			}
		})
	}
}

// buildSignerLocal builds the reference signer extension into a temp dir.
func buildSignerLocal(t *testing.T) string {
	t.Helper()
	exe := filepath.Join(t.TempDir(), "signer-local")
	if runtime.GOOS == "windows" {
		exe += ".exe"
	}
	build := exec.Command("go", "build", "-o", exe, "../halostat-ext-signer-local")
	build.Stderr = os.Stderr
	if err := build.Run(); err != nil {
		t.Fatalf("building the reference extension: %v", err)
	}
	return exe
}

// **A signer extension holding both keys signs both halves**
// (DIVERGENCE 5.806): the hub computes μ from the message, the extension
// signs it with its ML-DSA-87 key, and the hub checks it over the
// message. What comes out is held by the node's own verifiers with the
// ML-DSA-87 key trusted -- which requires both halves (5.801) -- for a
// job, every step of a plan (signPayloads, `orch plan`'s path) and a tree
// manifest. Driven through the real reference extension, built here.
func TestASignerExtensionWithBothKeysSignsBothHalves(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the reference signer extension")
	}
	exe := buildSignerLocal(t)
	key, err := jobsign.GenerateKey("")
	if err != nil {
		t.Fatal(err)
	}
	if key.PQ == nil {
		t.Fatal("keys signer create's default key has no ML-DSA half")
	}
	pemBytes, err := jobsign.EncodePrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(t.TempDir(), "signer.key")
	if err := fileperm.WriteFile(keyPath, pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HALOSTAT_EXT_SIGNER_KEY_FILE", keyPath)
	lines, err := jobsign.FormatSignerKeys("ops", key)
	if err != nil {
		t.Fatal(err)
	}
	trusted, errs := jobsign.ParseSignerKeys(lines)
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	if !jobsign.TrustsPQ(trusted) {
		t.Fatal("the trusted keys hold no ML-DSA-87 key, so this would not test the second half")
	}

	p := jobsign.Payload{JID: "20261209000000000000", Target: "web*", TargetKind: "glob",
		Fun: "test.ping", Env: "base", Expires: time.Now().Add(time.Minute)}
	q := p
	q.JID, q.Fun = "20261209000000000001", "state.apply"
	sigs, err := signPayloads("", exe, []jobsign.Payload{p, q})
	if err != nil {
		t.Fatal(err)
	}
	for i, payload := range []jobsign.Payload{p, q} {
		if n := len(strings.Fields(sigs[i])); n != 2 {
			t.Fatalf("job %d's signature has %d halves", i, n)
		}
		if _, err := jobsign.Verify(trusted, payload, sigs[i]); err != nil {
			t.Errorf("a node would refuse job %d: %v", i, err)
		}
	}
	// One job's ML-DSA half on the other: the halves are per message.
	swapped := strings.Fields(sigs[0])[0] + " " + strings.Fields(sigs[1])[1]
	if _, err := jobsign.Verify(trusted, p, swapped); err == nil {
		t.Error("a job verified with another job's ML-DSA half")
	}

	raw := []byte(`{"schema":"halite-tree-v1","files":[]}` + "\n")
	tree, err := signWithExtension(context.Background(), exe, []signItem{{
		digest:  func(c elliptic.Curve) ([]byte, error) { return treesign.Digest(c, raw) },
		message: treesign.PQMessage(raw),
	}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := treesign.Verify(trusted, raw, []byte(tree[0].join("\n")+"\n")); err != nil {
		t.Errorf("a node would refuse the manifest: %v", err)
	}
}

// **`tree sign --sign-extension` writes both halves, and `tree verify`
// takes them with the ML-DSA key trusted**: the commands themselves, run
// as halostat-hub, rather than the function they share -- so the message
// the tree's ML-DSA half covers (the domain and the bytes,
// treesign.PQMessage) is the command's choice under test, not this
// file's.
func TestTreeSignThroughAnExtensionVerifiesWithBothKeys(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the reference signer extension")
	}
	exe := buildSignerLocal(t)
	key, err := jobsign.GenerateKey("")
	if err != nil {
		t.Fatal(err)
	}
	pemBytes, err := jobsign.EncodePrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(t.TempDir(), "signer.key")
	if err := fileperm.WriteFile(keyPath, pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HALOSTAT_EXT_SIGNER_KEY_FILE", keyPath)
	lines, err := jobsign.FormatSignerKeys("ops", key)
	if err != nil {
		t.Fatal(err)
	}
	keysFile := filepath.Join(t.TempDir(), "keys")
	if err := os.WriteFile(keysFile, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tree := salttree(t, map[string]string{"top.sls": "base:\n  '*':\n    - web\n", "web.sls": "{}\n"})

	for _, args := range [][]string{
		{"tree", "manifest", tree, "--env", "base"},
		{"tree", "sign", tree, "--sign-extension", exe},
	} {
		if r := run(t, args...); r.code != 0 {
			t.Fatalf("%v: exit %d\n%s%s", args, r.code, r.stdout, r.stderr)
		}
	}
	sig, err := os.ReadFile(filepath.Join(tree, filepath.FromSlash(treesign.SignaturePath)))
	if err != nil {
		t.Fatal(err)
	}
	if n := len(strings.Fields(string(sig))); n != 2 {
		t.Fatalf("manifest.sig holds %d signatures; a signer with both keys writes two", n)
	}
	if r := run(t, "tree", "verify", tree, "--env", "base", "--keys", keysFile); r.code != 0 {
		t.Fatalf("tree verify with both keys trusted: exit %d\n%s%s", r.code, r.stdout, r.stderr)
	}
}
