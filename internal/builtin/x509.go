package builtin

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"strings"

	"github.com/halostat/halostat/internal/atomicfile"
	"time"

	"github.com/halostat/halostat/internal/value"
)

// The x509 module of SPEC section 15.2: certificate and key generation,
// CSR creation, signing, and inspection, on crypto/x509 directly.
//
// Salt's x509 module needs M2Crypto or `cryptography`, both of which
// compile against OpenSSL headers, and getting either onto a node is the
// single most common reason a Salt install fails. There is nothing here
// to install: the standard library has the whole of it.
//
// Two rules run through this file. A private key is written 0600 and
// never returned by a function that a template could print. And every
// parameter that has a weak setting has a floor rather than a default —
// an RSA key smaller than 3072 bits is refused, not quietly upgraded,
// because a tree asking for 2048 should learn that it did.

// minRSABits is the smallest RSA key this module will generate.
//
// 3072 is CNSA 1.0's floor for RSA, the profile halostat holds to where it
// chooses (SPEC 27.4). It was 2048 -- NIST SP 800-57's floor and Salt's
// own default -- until DIVERGENCE 5.798, so a Salt tree that spells
// `keysize: 2048` is refused here where Salt would make the key. That is
// the point: a tree asking for less is refused rather than silently given
// more, because the tree is wrong, and it should be told. Salt itself
// accepts 3072 and 4096 (`salt/utils/x509.py`, generate_rsa_privkey), so
// the fix is a number in the tree that Salt also reads.
const minRSABits = 3072

// defaultCertDays is how long a certificate lasts when a tree does not
// say. A year is short enough to force the renewal path to work and long
// enough not to surprise anyone.
const defaultCertDays = 365

// keySpec is a request for a private key.
type keySpec struct {
	Algorithm string // rsa, ec, ed25519
	Bits      int    // rsa
	Curve     string // ec: p256, p384, p521
}

func (k keySpec) describe() string {
	switch k.Algorithm {
	case "rsa":
		return fmt.Sprintf("rsa %d", k.Bits)
	case "ec":
		return "ec " + k.Curve
	}
	return k.Algorithm
}

// parseKeySpec reads the algorithm arguments a tree may write, and
// refuses the combinations that are wrong rather than guessing at them.
//
// `algo` and `keysize` are Salt's names, and `keysize` carries Salt's
// double meaning: the bit length of an RSA key, and the size of the
// curve for an EC one, where 256, 384 and 521 select P-256, P-384 and
// P-521 (`salt/utils/x509.py`, generate_rsa_privkey and
// generate_ec_privkey). There is one size argument because Salt has one,
// and a tree written for Salt says `keysize: 4096`.
//
// Zero means "whatever the algorithm's default is", which is how Salt
// spells it as None. It cannot be a fixed default on the parameter,
// because the default differs by algorithm.
func parseKeySpec(algo string, keysize int64) (keySpec, error) {
	k := keySpec{Algorithm: strings.ToLower(strings.TrimSpace(algo))}
	if k.Algorithm == "" {
		k.Algorithm = "rsa"
	}
	switch k.Algorithm {
	case "rsa":
		k.Bits = int(keysize)
		if k.Bits == 0 {
			k.Bits = 4096
		}
		if k.Bits < minRSABits {
			return k, fmt.Errorf("an RSA key of %d bits is too small; %d is the minimum this module will generate",
				k.Bits, minRSABits)
		}
		if k.Bits%8 != 0 {
			return k, fmt.Errorf("an RSA key size must be a multiple of 8, found %d", k.Bits)
		}
	case "ec", "ecdsa":
		k.Algorithm = "ec"
		switch keysize {
		case 256:
			// Refused by name, as the hub refuses a P-256 request key
			// (DIVERGENCE 5.789). Salt's default curve is P-256
			// (generate_ec_privkey's keysize=256), and halostat's was too
			// until DIVERGENCE 5.798; under CNSA 1.0 the curve is P-384.
			// A key already on disk is still read and still signs: only
			// making a new one is refused.
			return k, fmt.Errorf("halostat does not generate P-256 keys; keysize: 384 is P-384, " +
				"which is the default when keysize is left out")
		case 0, 384:
			k.Curve = "p384"
		case 521:
			k.Curve = "p521"
		case 512:
			// The one wrong number worth naming. P-521 is not a typo for
			// 512, and a tree that says 512 means the curve it cannot
			// have rather than a curve half the size.
			return k, fmt.Errorf("there is no 512-bit curve; keysize: 521 is P-521, which is the one you want")
		default:
			return k, fmt.Errorf("an EC keysize of %d has no curve; halostat generates 384 and 521", keysize)
		}
	case "ed25519":
		if keysize != 0 {
			return k, fmt.Errorf("ed25519 keys have one size, so keysize: %d cannot be honoured; remove it", keysize)
		}
		// Generated in FIPS mode too. Ed25519 is an approved signature
		// algorithm under FIPS 186-5 (February 2023), and the Go
		// Cryptographic Module lists EdDSA key generation, signing and
		// verification as approved: v1.0.0 (CMVP #5247, CAVP A6650) and
		// v1.26.0, the pinned module since 5.800 (CMVP #5581, CAVP A8028),
		// with its own self-tests in crypto/internal/fips140/ed25519.
		// This used to refuse it, on SPEC 27.4's word that Ed25519 was
		// not approved, which was true only before FIPS 186-5 (5.723).
		// A FIPS peer built on an older OpenSSL FIPS provider may still
		// not accept an Ed25519 key; that is the peer's limit, and the
		// tree that names the algorithm is the place to know it.
	default:
		return k, fmt.Errorf("unknown key algorithm %q; halostat generates rsa, ec, and ed25519 keys", algo)
	}
	return k, nil
}

func curveByName(name string) (elliptic.Curve, error) {
	switch strings.ToLower(strings.TrimPrefix(name, "secp")) {
	case "p384", "384r1":
		return elliptic.P384(), nil
	case "p521", "521r1":
		return elliptic.P521(), nil
	}
	// P-224 is deliberately absent: it is below the 128-bit security
	// level and no longer accepted by public CAs. P-256 is absent since
	// DIVERGENCE 5.798: parseKeySpec refuses it by name first, and this
	// is the second lock on the same door.
	return nil, fmt.Errorf("unknown curve %q; halostat generates p384 and p521", name)
}

// signatureAlgorithmFor is the algorithm a certificate or a request is
// signed with, given the key that signs it.
//
// For an RSA key, SHA-384 with PKCS #1 v1.5. Go's own choice is SHA-256,
// and so is Salt's `digest` default; CNSA 1.0 asks for SHA-384, and every
// verifier in common use accepts it. Until DIVERGENCE 5.798 an RSA CA
// signed over SHA-256 while a P-384 one signed over SHA-384, so the
// digest followed the key's type rather than the profile.
//
// For every other key, zero, which leaves Go to choose -- and Go chooses
// by curve, SHA-384 for P-384 and SHA-512 for P-521, which is already the
// profile. Ed25519 has no choice to make. An existing P-256 CA key still
// signs, over SHA-256, because that is the hash its curve takes.
func signatureAlgorithmFor(signer crypto.Signer) x509.SignatureAlgorithm {
	if _, ok := signer.Public().(*rsa.PublicKey); ok {
		return x509.SHA384WithRSA
	}
	return x509.UnknownSignatureAlgorithm
}

// generateKey makes a private key to a spec.
func generateKey(k keySpec) (crypto.Signer, error) {
	switch k.Algorithm {
	case "rsa":
		return rsa.GenerateKey(rand.Reader, k.Bits)
	case "ec":
		c, err := curveByName(k.Curve)
		if err != nil {
			return nil, err
		}
		return ecdsa.GenerateKey(c, rand.Reader)
	case "ed25519":
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		return priv, err
	}
	return nil, fmt.Errorf("unknown key algorithm %q", k.Algorithm)
}

// encodePrivateKey renders a key as PKCS#8 PEM, which every modern tool
// reads and which carries the algorithm inside it.
func encodePrivateKey(key crypto.Signer) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// loadPrivateKey reads a key from a path or from PEM text.
//
// Both PKCS#8 and the older PKCS#1 and SEC 1 forms are accepted, because
// an existing tree's keys were written by whatever tool made them.
func loadPrivateKey(source string) (crypto.Signer, error) {
	data, err := pemSource(source)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("no PEM block found in the private key")
	}
	if strings.Contains(block.Type, "ENCRYPTED") {
		return nil, fmt.Errorf("the private key is encrypted; halostat does not prompt for a passphrase")
	}
	if k, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		signer, ok := k.(crypto.Signer)
		if !ok {
			return nil, fmt.Errorf("the private key is not a signing key")
		}
		return signer, nil
	}
	if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	if k, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	return nil, fmt.Errorf("the private key is not in a form halostat reads: PKCS#8, PKCS#1, and SEC 1 are supported")
}

// pemSource accepts either a path or the PEM text itself, which is how
// Salt trees pass these around.
func pemSource(source string) ([]byte, error) {
	if strings.Contains(source, "-----BEGIN") {
		return []byte(source), nil
	}
	if source == "" {
		return nil, fmt.Errorf("no path or PEM text was given")
	}
	return atomicfile.Read(source)
}

// loadCertificate reads a certificate from a path or from PEM text.
func loadCertificate(source string) (*x509.Certificate, error) {
	data, err := pemSource(source)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("no PEM block found in the certificate")
	}
	return x509.ParseCertificate(block.Bytes)
}

// ---- subject and extension handling ----

// buildSubject reads the distinguished-name arguments a tree writes.
func buildSubject(args *value.Map) pkix.Name {
	get := func(names ...string) []string {
		for _, n := range names {
			if v, ok := args.Get(n); ok && v != nil {
				if s := value.KeyString(v); s != "" {
					return []string{s}
				}
			}
		}
		return nil
	}
	n := pkix.Name{
		Country:            get("C", "country"),
		Organization:       get("O", "organization"),
		OrganizationalUnit: get("OU", "organizational_unit"),
		Locality:           get("L", "locality"),
		Province:           get("ST", "state", "province"),
	}
	if cn := get("CN", "common_name"); len(cn) > 0 {
		n.CommonName = cn[0]
	}
	return n
}

// parseSANs splits the subject alternative names into the four kinds
// crypto/x509 keeps separately. A bare name is a DNS name, which is what
// a tree means nine times in ten.
func parseSANs(entries []string) (dns []string, ips []net.IP, emails []string, uris []*url.URL, err error) {
	for _, raw := range entries {
		e := strings.TrimSpace(raw)
		if e == "" {
			continue
		}
		kind, rest, hasPrefix := strings.Cut(e, ":")
		if hasPrefix {
			switch strings.ToUpper(strings.TrimSpace(kind)) {
			case "DNS":
				dns = append(dns, strings.TrimSpace(rest))
				continue
			case "IP":
				ip := net.ParseIP(strings.TrimSpace(rest))
				if ip == nil {
					return nil, nil, nil, nil, fmt.Errorf("subject alternative name %q is not an IP address", rest)
				}
				ips = append(ips, ip)
				continue
			case "EMAIL":
				emails = append(emails, strings.TrimSpace(rest))
				continue
			case "URI":
				u, perr := url.Parse(strings.TrimSpace(rest))
				if perr != nil {
					return nil, nil, nil, nil, fmt.Errorf("subject alternative name %q is not a URI: %w", rest, perr)
				}
				uris = append(uris, u)
				continue
			}
		}
		// No prefix. An address is an IP, an at sign is an email, and
		// anything else is a DNS name.
		if ip := net.ParseIP(e); ip != nil {
			ips = append(ips, ip)
			continue
		}
		if strings.Contains(e, "@") {
			emails = append(emails, e)
			continue
		}
		dns = append(dns, e)
	}
	return dns, ips, emails, uris, nil
}

// parseKeyUsage reads the key usage names a tree writes.
var keyUsageNames = map[string]x509.KeyUsage{
	"digitalsignature":  x509.KeyUsageDigitalSignature,
	"contentcommitment": x509.KeyUsageContentCommitment,
	"nonrepudiation":    x509.KeyUsageContentCommitment,
	"keyencipherment":   x509.KeyUsageKeyEncipherment,
	"dataencipherment":  x509.KeyUsageDataEncipherment,
	"keyagreement":      x509.KeyUsageKeyAgreement,
	"keycertsign":       x509.KeyUsageCertSign,
	"crlsign":           x509.KeyUsageCRLSign,
	"encipheronly":      x509.KeyUsageEncipherOnly,
	"decipheronly":      x509.KeyUsageDecipherOnly,
}

var extKeyUsageNames = map[string]x509.ExtKeyUsage{
	"serverauth":      x509.ExtKeyUsageServerAuth,
	"clientauth":      x509.ExtKeyUsageClientAuth,
	"codesigning":     x509.ExtKeyUsageCodeSigning,
	"emailprotection": x509.ExtKeyUsageEmailProtection,
	"timestamping":    x509.ExtKeyUsageTimeStamping,
	"ocspsigning":     x509.ExtKeyUsageOCSPSigning,
	"any":             x509.ExtKeyUsageAny,
}

func parseKeyUsage(names []string) (x509.KeyUsage, error) {
	var out x509.KeyUsage
	for _, n := range names {
		u, ok := keyUsageNames[normaliseUsage(n)]
		if !ok {
			return 0, fmt.Errorf("unknown key usage %q", n)
		}
		out |= u
	}
	return out, nil
}

func parseExtKeyUsage(names []string) ([]x509.ExtKeyUsage, error) {
	var out []x509.ExtKeyUsage
	for _, n := range names {
		u, ok := extKeyUsageNames[normaliseUsage(n)]
		if !ok {
			return nil, fmt.Errorf("unknown extended key usage %q", n)
		}
		out = append(out, u)
	}
	return out, nil
}

// normaliseUsage accepts the several spellings a tree may use:
// "digitalSignature", "digital_signature", and "Digital Signature".
func normaliseUsage(s string) string {
	r := strings.NewReplacer("_", "", "-", "", " ", "")
	return strings.ToLower(r.Replace(strings.TrimSpace(s)))
}

// serialNumber draws a random 128-bit serial, which is what the CA/Browser
// Forum requires and what makes a serial unguessable.
func serialNumber() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	n, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, err
	}
	// A zero serial is legal but useless; nudge it to one.
	if n.Sign() == 0 {
		return big.NewInt(1), nil
	}
	return n, nil
}

// certFields renders a parsed certificate for a template or a report.
func certFields(c *x509.Certificate) *value.Map {
	m := value.NewMap(16)
	m.Set("subject", c.Subject.String())
	m.Set("issuer", c.Issuer.String())
	m.Set("common_name", c.Subject.CommonName)
	m.Set("serial_number", c.SerialNumber.String())
	m.Set("not_before", c.NotBefore.UTC().Format(time.RFC3339))
	m.Set("not_after", c.NotAfter.UTC().Format(time.RFC3339))
	m.Set("is_ca", c.IsCA)
	m.Set("signature_algorithm", c.SignatureAlgorithm.String())
	m.Set("public_key_algorithm", c.PublicKeyAlgorithm.String())
	m.Set("self_signed", c.Subject.String() == c.Issuer.String())

	sans := sanStrings(c)
	names := make([]any, 0, len(sans))
	for _, n := range sans {
		names = append(names, n)
	}
	m.Set("subject_alt_names", names)

	// The fingerprint is what an operator compares by eye, so it is
	// rendered the way every other tool renders it.
	m.Set("sha256_fingerprint", fingerprint(c.Raw))
	m.Set("days_remaining", int64(time.Until(c.NotAfter)/(24*time.Hour)))
	return m
}

// sanStrings is a certificate's subject alternative names in the form a
// tree writes them, DNS: then IP: then email: then URI:. read_certificate
// prints them this way and certificate_managed compares them this way.
func sanStrings(c *x509.Certificate) []string {
	names := make([]string, 0, len(c.DNSNames)+len(c.IPAddresses)+len(c.EmailAddresses)+len(c.URIs))
	for _, d := range c.DNSNames {
		names = append(names, "DNS:"+d)
	}
	for _, ip := range c.IPAddresses {
		names = append(names, "IP:"+ip.String())
	}
	for _, e := range c.EmailAddresses {
		names = append(names, "email:"+e)
	}
	for _, u := range c.URIs {
		names = append(names, "URI:"+u.String())
	}
	return names
}

func fingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = fmt.Sprintf("%02X", b)
	}
	return strings.Join(parts, ":")
}
