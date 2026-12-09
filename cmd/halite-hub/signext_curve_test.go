package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/edlitmus/halite/internal/fileperm"
	"github.com/edlitmus/halite/internal/jobsign"
	"github.com/edlitmus/halite/internal/treesign"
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
	build := exec.Command("go", "build", "-o", exe, "../halite-ext-signer-local")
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
			t.Setenv("HALITE_EXT_SIGNER_KEY_FILE", keyPath)
			trusted := []jobsign.SignerKey{{Name: "ops", Key: &key.PublicKey}}
			ctx := context.Background()

			p := jobsign.Payload{JID: "20261204000000000000", Target: "web*", TargetKind: "glob",
				Fun: "test.ping", Env: "base", Expires: time.Now().Add(time.Minute)}
			der, err := signDigestWithExtension(ctx, exe, func(c elliptic.Curve) ([]byte, error) {
				return jobsign.Digest(c, p)
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := jobsign.Verify(trusted, p, base64.StdEncoding.EncodeToString(der)); err != nil {
				t.Errorf("a node would refuse the job: %v", err)
			}

			raw := []byte(`{"schema":"halite-tree-v1","files":[]}` + "\n")
			der, err = signDigestWithExtension(ctx, exe, func(c elliptic.Curve) ([]byte, error) {
				return treesign.Digest(c, raw)
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := treesign.Verify(trusted, raw, []byte(base64.StdEncoding.EncodeToString(der)+"\n")); err != nil {
				t.Errorf("a node would refuse the manifest: %v", err)
			}
		})
	}
}
