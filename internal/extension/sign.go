package extension

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/halostat/halostat/internal/fileperm"
	"github.com/halostat/halostat/internal/jobsign"
)

// Signing a bundle, for whoever publishes an extension.
//
// It was only `go run ./tools/extbundle`, which needs a checkout of this
// repository and a Go toolchain on the machine that signs -- so signing
// could not be a job an estate ran for itself. `halostat-hub extensions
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
	Key      *jobsign.PrivateKey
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
	if o.Key == nil {
		return nil, fmt.Errorf("there is no signing key")
	}
	if err := checkSigningKey(o.Key.EC); err != nil {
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
// private key, PKCS #8 in PEM, and since DIVERGENCE 5.802 an ML-DSA-87
// key after it in a second block. A file from before 5.802 holds the
// P-384 block alone and still loads; it signs with the P-384 half only.
//
// A key file from before DIVERGENCE 5.791 holds a 64-byte Ed25519 key in
// base64. It is recognised and refused by name, because the remedy is a
// new key and a new trust line on every node, not a repaired file.
func LoadSigningKey(path string) (*jobsign.PrivateKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, rest := pem.Decode(raw)
	if block == nil {
		if decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw))); err == nil &&
			len(decoded) == ed25519.PrivateKeySize {
			return nil, fmt.Errorf("%s is an Ed25519 signing key, which extensions are no longer signed "+
				"with: make a P-384 one with `halostat-hub extensions key create`, trust it on every node, "+
				"and sign each bundle again (DIVERGENCE 5.791)", path)
		}
		return nil, fmt.Errorf("%s is not a signing key: it holds no PEM block", path)
	}
	key := &jobsign.PrivateKey{}
	for ; block != nil; block, rest = pem.Decode(rest) {
		if block.Type != "PRIVATE KEY" {
			return nil, fmt.Errorf("%s holds a %q block and a signing key is a PRIVATE KEY", path, block.Type)
		}
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%s is not a signing key: %w", path, err)
		}
		switch k := parsed.(type) {
		case *ecdsa.PrivateKey:
			if err := checkSigningKey(k); err != nil {
				return nil, fmt.Errorf("%s: %w", path, err)
			}
			if key.EC != nil {
				return nil, fmt.Errorf("%s holds two P-384 keys; a key file holds one publisher's key", path)
			}
			key.EC = k
		case *mldsa.PrivateKey:
			if k.PublicKey().Parameters() != mldsa.MLDSA87() {
				return nil, fmt.Errorf("%s holds an %s key, and extensions are signed with ML-DSA-87 only "+
					"(DIVERGENCE 5.802)", path, k.PublicKey().Parameters())
			}
			if key.PQ != nil {
				return nil, fmt.Errorf("%s holds two ML-DSA keys; a key file holds one publisher's key", path)
			}
			key.PQ = k
		default:
			return nil, fmt.Errorf("%s holds a %T, and extensions are signed with ECDSA P-384 and ML-DSA-87", path, parsed)
		}
	}
	if key.EC == nil {
		return nil, fmt.Errorf("%s holds no P-384 key; every extension signature has a P-384 half", path)
	}
	return key, nil
}

// EncodeSigningKey is the file LoadSigningKey reads: a PKCS #8 block
// per half, P-384 first.
func EncodeSigningKey(key *jobsign.PrivateKey) ([]byte, error) {
	return jobsign.EncodePrivateKey(key)
}

// CreateSigningKey makes a signing key at path, readable by its owner
// alone, and refuses to replace one: every extension signed with the old
// key would stop verifying the moment a node trusted only the new one.
//
// algorithm is `--key-algorithm`: "" or "ecdsa-p384+ml-dsa-87" for the
// hybrid, the default since DIVERGENCE 5.802, or "ecdsa-p384" for the
// P-384 key alone -- jobsign.GenerateKey's spellings, for one vocabulary.
func CreateSigningKey(path, algorithm string) (*jobsign.PrivateKey, error) {
	if _, err := os.Stat(path); err == nil {
		return nil, fmt.Errorf("%s already exists; a signing key is never replaced", path)
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	key, err := jobsign.GenerateKey(algorithm)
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
	return key, nil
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
