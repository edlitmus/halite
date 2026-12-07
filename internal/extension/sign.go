package extension

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/edlitmus/halite/internal/fileperm"
)

// Signing a bundle, for whoever publishes an extension.
//
// It was only `go run ./tools/extbundle`, which needs a checkout of this
// repository and a Go toolchain on the machine that signs -- so signing
// could not be a job an estate ran for itself. `halite-hub extensions
// sign` and extbundle are both this, so they cannot sign differently.
// DIVERGENCE 5.260.

// SignOptions is one bundle to sign.
type SignOptions struct {
	// Dir holds the executable; the manifest and the signature are
	// written beside it.
	Dir, Name, Version, Kind string
	// Exe is the executable, relative to Dir.
	Exe string
	// Platform is `goos/goarch`, checked against the executable rather
	// than believed; empty reads it from the executable.
	Platform string
	Declares []string
	Key      *ecdsa.PrivateKey
}

// SignBundle writes the manifest of everything in Dir and its signature,
// and answers with the Merkle root a node pins.
//
// The platform is read before anything is written, so a bundle that is
// going to be refused leaves nothing behind.
func SignBundle(o SignOptions) ([]byte, error) {
	if o.Dir == "" || o.Name == "" || o.Exe == "" {
		return nil, fmt.Errorf("a bundle needs a directory, a name and an executable")
	}
	if err := checkSigningKey(o.Key); err != nil {
		return nil, err
	}
	if o.Version == "" {
		o.Version = "1.0.0"
	}
	if o.Kind == "" {
		o.Kind = "module"
	}
	target, err := ExecutablePlatform(filepath.Join(o.Dir, o.Exe), o.Platform)
	if err != nil {
		return nil, err
	}
	manifest, err := Build(o.Dir, Manifest{
		Name: o.Name, Version: o.Version, Kind: o.Kind,
		Executables: map[string]string{target: o.Exe},
		Declares:    o.Declares,
	})
	if err != nil {
		return nil, err
	}
	raw, err := manifest.Encode()
	if err != nil {
		return nil, err
	}
	if err := fileperm.WriteFile(filepath.Join(o.Dir, ManifestName), raw, 0o644); err != nil {
		return nil, err
	}
	root, err := manifest.SigningRoot()
	if err != nil {
		return nil, err
	}
	signature, err := Sign(o.Key, root)
	if err != nil {
		return nil, err
	}
	if err := fileperm.WriteFile(filepath.Join(o.Dir, SignatureName), signature, 0o644); err != nil {
		return nil, err
	}
	return root, nil
}

// LoadSigningKey reads a key CreateSigningKey wrote: an ECDSA P-384
// private key, PKCS #8 in PEM.
//
// A key file from before DIVERGENCE 5.791 holds a 64-byte Ed25519 key in
// base64. It is recognised and refused by name, because the remedy is a
// new key and a new trust line on every node, not a repaired file.
func LoadSigningKey(path string) (*ecdsa.PrivateKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		if decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw))); err == nil &&
			len(decoded) == ed25519.PrivateKeySize {
			return nil, fmt.Errorf("%s is an Ed25519 signing key, which extensions are no longer signed "+
				"with: make a P-384 one with `halite-hub extensions key create`, trust it on every node, "+
				"and sign each bundle again (DIVERGENCE 5.791)", path)
		}
		return nil, fmt.Errorf("%s is not a signing key: it holds no PEM block", path)
	}
	if block.Type != "PRIVATE KEY" {
		return nil, fmt.Errorf("%s holds a %q block and a signing key is a PRIVATE KEY", path, block.Type)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%s is not a signing key: %w", path, err)
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%s holds a %T, and extensions are signed with ECDSA P-384", path, parsed)
	}
	if err := checkSigningKey(key); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return key, nil
}

// EncodeSigningKey is the file LoadSigningKey reads.
func EncodeSigningKey(key *ecdsa.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// CreateSigningKey makes a signing key at path, readable by its owner
// alone, and refuses to replace one: every extension signed with the old
// key would stop verifying the moment a node trusted only the new one.
func CreateSigningKey(path string) (*ecdsa.PublicKey, error) {
	if _, err := os.Stat(path); err == nil {
		return nil, fmt.Errorf("%s already exists; a signing key is never replaced", path)
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, err
	}
	encoded, err := EncodeSigningKey(key)
	if err != nil {
		return nil, err
	}
	if err := fileperm.WriteFile(path, encoded, 0o600); err != nil {
		return nil, err
	}
	return &key.PublicKey, nil
}

// SplitDeclares reads `network,root`, on a comma.
//
// Not filepath.SplitList, which splits on the operating system's path
// list separator: `network,root` was one declaration named
// "network,root" everywhere, and a declaration that does not parse is a
// permission the sandbox never grants.
func SplitDeclares(v string) []string {
	var out []string
	for _, part := range strings.Split(v, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}
