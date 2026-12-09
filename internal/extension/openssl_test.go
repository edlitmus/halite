package extension

import (
	"bytes"
	"encoding/base64"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The format docs/extensions.md gives "for anybody writing a signer of
// their own" is checked against a signer and a verifier this package did
// not write. A signature verified only by the code that made it shows the
// code agrees with itself; jobsign holds its own signatures to the same
// test. DIVERGENCE 5.791.
//
// Three claims, each in the direction an outsider would rely on it:
// openssl verifies what SignBundle wrote, given only the documented
// message (domain || root) and -sha384; this package verifies what
// openssl signed the same way; and the trust-key line is the base64 of
// the DER public key openssl prints, so an operator holding a key in an
// HSM or a KMS can write the line without this binary.
func TestOpenSSLAndThisPackageAgreeOnTheBundleFormat(t *testing.T) {
	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("openssl is not on this machine, so the foreign check cannot run here")
	}
	run := func(args ...string) []byte {
		t.Helper()
		out, err := exec.Command(openssl, args...).CombinedOutput()
		if err != nil {
			t.Fatalf("openssl %s: %v: %s", strings.Join(args, " "), err, out)
		}
		return out
	}
	write := func(path string, data []byte) string {
		t.Helper()
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}

	work := t.TempDir()
	keyPath := filepath.Join(work, "extension.key")
	// The P-384 key alone: this test is about the P-384 half, which
	// `openssl dgst` reads as the whole file only when there is no second
	// half. TestOpenSSLVerifiesTheMLDSAHalfOfABundle has the other.
	made, err := CreateSigningKey(keyPath, "ecdsa-p384")
	if err != nil {
		t.Fatal(err)
	}
	private, err := LoadSigningKey(keyPath)
	if err != nil {
		t.Fatal(err)
	}

	dir, _, _ := aBundle(t, nil)
	root, err := SignBundle(SignOptions{
		Dir: dir, Name: "echo", Version: "1.0.0", Exe: "echo", Platform: "linux/amd64", Key: private,
	})
	if err != nil {
		t.Fatal(err)
	}
	message := write(filepath.Join(work, "message"), append([]byte("halite-extension-bundle-v3\x00"), root...))

	pubPath := filepath.Join(work, "extension.pub")
	run("pkey", "-in", keyPath, "-pubout", "-out", pubPath)
	if out := run("dgst", "-sha384", "-verify", pubPath, "-signature",
		filepath.Join(dir, SignatureName), message); !bytes.Contains(out, []byte("Verified OK")) {
		t.Errorf("openssl said %q", out)
	}
	// The other half of the same claim, or the check above shows only
	// that openssl ran.
	changed := write(filepath.Join(work, "changed"), append([]byte("halite-extension-bundle-v2\x00"), root...))
	if out, err := exec.Command(openssl, "dgst", "-sha384", "-verify", pubPath, "-signature",
		filepath.Join(dir, SignatureName), changed).CombinedOutput(); err == nil {
		t.Errorf("openssl verified the signature over a different domain: %s", out)
	}

	// openssl signs; this package verifies.
	theirs := filepath.Join(work, "theirs.sig")
	run("dgst", "-sha384", "-sign", keyPath, "-out", theirs, message)
	signature, err := os.ReadFile(theirs)
	if err != nil {
		t.Fatal(err)
	}
	public := &made.EC.PublicKey
	if _, err := Verify([]TrustKey{{Name: "k", Key: public}}, root, signature); err != nil {
		t.Errorf("a signature openssl made over the documented message does not verify: %v", err)
	}

	// The trust-key line from openssl's DER.
	der := run("pkey", "-in", keyPath, "-pubout", "-outform", "DER")
	ours, err := FormatTrustKey("k", public)
	if err != nil {
		t.Fatal(err)
	}
	if want := "k " + base64.StdEncoding.EncodeToString(der); ours != want {
		t.Errorf("the trust key line is %q and openssl's DER makes %q", ours, want)
	}
}
