package extsigner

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
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/halostat/halostat/ext"
	"github.com/halostat/halostat/internal/bridge"
	"github.com/halostat/halostat/internal/fileperm"
	"github.com/halostat/halostat/internal/jobsign"
)

// The whole chain, with nothing faked: the real reference extension
// binary, built here; the real bridge protocol over a real pipe to a
// real process; a real digest signed and a real signature verified
// against the public key the same extension reports.
//
// Package extsigner and internal/jobsign each have their own tests
// against a fake Caller and a fake key respectively. This one exists
// because a signature that verifies against the code that produced it
// is not yet a signature format anything else can produce or check --
// DIVERGENCE 5.128 makes the identical point about jobsign's own ASN.1
// DER, driven against `openssl dgst -verify`. Here the thing being
// crossed is a process boundary rather than another program, and the
// boundary is where a request or a response gets reshaped wrong.
//
// P-384, the one curve job signing takes: the extension is handed the
// 48 bytes of SHA-384 its key takes (DIVERGENCE 5.786). It was run on
// P-256 as well, with 32 bytes of SHA-256, until P-256 was refused
// (5.789); the reference extension now refuses a P-256 key at start,
// which TestTheReferenceSignerRefusesAP256Key holds.
func TestSignerExtensionSignsAndVerifiesForReal(t *testing.T) {
	exe := buildSignerExtension(t)
	signerRoundTrip(t, exe, elliptic.P384())
}

func signerRoundTrip(t *testing.T, exe string, curve elliptic.Curve) {

	dir := t.TempDir()
	keyPath := filepath.Join(dir, "signer.key")
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes, err := jobsign.EncodePrivateKey(&jobsign.PrivateKey{EC: key})
	if err != nil {
		t.Fatal(err)
	}
	// fileperm.WriteFile, not os.WriteFile: the signer refuses a key others can
	// read, and on Windows a plain write inherits BUILTIN\Users from the
	// directory, which the access-list check counts (DIVERGENCE 5.486).
	if err := fileperm.WriteFile(keyPath, pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	proc, err := bridge.Start(ctx, bridge.Options{
		Path:    exe,
		Kind:    ext.KindSigner,
		WorkDir: t.TempDir(),
		Env:     append(os.Environ(), "HALOSTAT_EXT_SIGNER_KEY_FILE="+keyPath),
	})
	if err != nil {
		t.Fatalf("starting the extension: %v", err)
	}
	defer proc.Close()

	signer := &Bridged{Name: exe, Ext: proc}

	pub, err := signer.PublicKey(ctx)
	if err != nil {
		t.Fatalf("public_key: %v", err)
	}
	if !pub.Equal(&key.PublicKey) {
		t.Error("the reported public key does not match the private key the extension was given")
	}

	payload := jobsign.Payload{JID: "20260929000000000000", Target: "web*", TargetKind: "glob",
		Fun: "test.ping", Env: "base", Expires: time.Now().Add(time.Minute)}
	digest, err := jobsign.Digest(pub.Curve, payload)
	if err != nil {
		t.Fatal(err)
	}

	// 48 bytes for P-384 and 32 for P-256, counted here rather than taken
	// from the helper that chose them.
	if want := map[string]int{"P-256": 32, "P-384": 48}[curve.Params().Name]; len(digest) != want {
		t.Errorf("a %s key is handed a %d-byte digest, want %d", curve.Params().Name, len(digest), want)
	}
	sig, err := signer.Sign(ctx, digest)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	if !ecdsa.VerifyASN1(pub, digest, sig) {
		t.Error("the extension's signature does not verify against its own reported public key")
	}

	// The same round trip through jobsign.Verify, which is what a node
	// actually calls -- proving the bridge output is not merely valid
	// ASN.1 DER but the exact thing require_job_signature checks.
	name, err := jobsign.Verify(
		[]jobsign.SignerKey{{Name: "bridged", Key: pub}}, payload,
		base64.StdEncoding.EncodeToString(sig))
	if err != nil {
		t.Fatalf("jobsign.Verify: %v", err)
	}
	if name != "bridged" {
		t.Errorf("verified against %q, want %q", name, "bridged")
	}

	// A digest signed once must not verify against a different payload
	// -- the ordinary property of a signature, checked here because it
	// is the property the whole bridge exists to carry across a process
	// boundary intact.
	other := jobsign.Payload{JID: payload.JID, Target: "db*", TargetKind: "glob",
		Fun: "test.ping", Env: "base", Expires: payload.Expires}
	if _, err := jobsign.Verify([]jobsign.SignerKey{{Name: "bridged", Key: pub}}, other,
		base64.StdEncoding.EncodeToString(sig)); err == nil {
		t.Error("a signature over one target verified against a different one")
	}
}

func TestSignerExtensionRefusesWithoutAKeyFile(t *testing.T) {
	exe := buildSignerExtension(t)
	ctx := context.Background()
	_, err := bridge.Start(ctx, bridge.Options{
		Path:    exe,
		Kind:    ext.KindSigner,
		WorkDir: t.TempDir(),
		// HALOSTAT_EXT_SIGNER_KEY_FILE deliberately absent.
		Env: os.Environ(),
	})
	if err == nil {
		t.Fatal("the extension started with no key file configured")
	}
}

var (
	buildOnce     sync.Once
	signerExePath string
	buildErr      error
)

// buildSignerExtension compiles the reference extension once per test
// binary run.
func buildSignerExtension(t *testing.T) string {
	t.Helper()
	buildOnce.Do(func() {
		dir, err := os.MkdirTemp("", "halostat-ext-signer-*")
		if err != nil {
			buildErr = err
			return
		}
		name := "signer-local"
		if runtime.GOOS == "windows" {
			name += ".exe"
		}
		signerExePath = filepath.Join(dir, name)
		build := exec.Command("go", "build", "-o", signerExePath, "../../cmd/halostat-ext-signer-local")
		build.Stderr = os.Stderr
		buildErr = build.Run()
	})
	if buildErr != nil {
		t.Fatalf("building the reference extension: %v", buildErr)
	}
	return signerExePath
}

// **The reference signer refuses a P-256 key at start** (DIVERGENCE
// 5.789), and says so, rather than starting and then signing jobs every
// node refuses. It reads its key with jobsign's own decoder, which is
// where the refusal lives.
func TestTheReferenceSignerRefusesAP256Key(t *testing.T) {
	exe := buildSignerExtension(t)
	keyPath := filepath.Join(t.TempDir(), "signer.key")
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes, err := jobsign.EncodePrivateKey(&jobsign.PrivateKey{EC: key})
	if err != nil {
		t.Fatal(err)
	}
	if err := fileperm.WriteFile(keyPath, pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	proc, err := bridge.Start(context.Background(), bridge.Options{
		Path:    exe,
		Kind:    ext.KindSigner,
		WorkDir: t.TempDir(),
		Env:     append(os.Environ(), "HALOSTAT_EXT_SIGNER_KEY_FILE="+keyPath),
	})
	if err == nil {
		proc.Close()
		t.Fatal("the reference signer started on a P-256 key")
	}
	if !strings.Contains(err.Error(), "P-256") {
		t.Errorf("the refusal does not name the curve: %v", err)
	}
}

// TestMain removes the directory the shared build was written into.
//
// The binary is built once per test process inside a sync.Once, so no
// single test can own its directory and t.TempDir cannot be used: every
// run used to leave a multi-megabyte directory in the OS temp dir (issue
// 1046, about 700 MB in four days on the dev host). os.Exit skips
// deferred calls, hence the explicit removal before it.
//
// The error is ignored on purpose. On Windows a binary that has only just
// exited can still be held open for a moment, and failing a green run
// over a cleanup that the OS temp-dir sweep will repeat anyway would turn
// a tidiness defect into a test failure.
func TestMain(m *testing.M) {
	code := m.Run()
	if signerExePath != "" {
		os.RemoveAll(filepath.Dir(signerExePath))
	}
	os.Exit(code)
}
