package builtin

import "testing"

// Everything in x509 and openssl_cert that writes a file to a path the
// caller chose is arbitrary_code, as a function and as a state (finding
// 74 of the 2026-12-10 audit): a certificate in a trust directory is a
// trust anchor. What only reads is not.
func TestEveryX509WriterIsArbitraryCodeAndEveryReaderIsNot(t *testing.T) {
	r := New()
	for name, want := range map[string]bool{
		"x509.create_certificate": true, "x509.create_csr": true, "x509.create_private_key": true,
		"openssl_cert.pkcs12_create": true,
		"x509.read_certificate":      false, "x509.expires": false, "openssl_cert.verify": false,
	} {
		sig, ok := r.Exec.Signatures().Lookup(name)
		if !ok {
			t.Errorf("%s is missing", name)
			continue
		}
		if sig.ArbitraryCode != want {
			t.Errorf("%s declares arbitrary_code %v, want %v", name, sig.ArbitraryCode, want)
		}
	}
	for _, name := range []string{"x509.certificate_managed", "x509.private_key_managed"} {
		if mod, ok := r.States.Lookup(name); !ok || !mod.Sig.ArbitraryCode {
			t.Errorf("the state %s (found %v) does not declare arbitrary_code", name, ok)
		}
	}
}
