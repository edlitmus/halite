package main

import (
	"crypto"
	"crypto/x509"
	"errors"
	"fmt"
	"io/fs"
	"time"

	"github.com/halostat/halostat/internal/atomicfile"
	"github.com/halostat/halostat/internal/cli"
	"github.com/halostat/halostat/internal/pki"
)

// runKeysOperatorRenew is `keys operator renew <name>`: it renews an
// operator's existing pair when it is due, and does nothing otherwise, so
// that a state or a timer can run it every day.
//
// Nothing renewed an operator's ML-DSA-87 certificate. halostat renews no
// operator certificate, and an estate that keeps them renewed with
// Salt's x509.certificate_managed can only make the P-384 one: the
// ML-DSA-87 half then expired on its own, and a hub under
// GODEBUG=tlsauth=pq refused that operator from that day (issue 1243,
// DIVERGENCE 5.804.15).
//
// Both halves are renewed together, when either has less than --within
// left or is not signed by the hub's current CA for it (after `keys
// rotate-ca`), so that they keep one expiry. Each keeps its key: a copy of
// the key elsewhere, a scraper's or the API's, goes on working. A hub with
// an ML-DSA-87 CA and an operator with no ML-DSA-87 half is given one, with
// a new key, since there is none to keep.
func runKeysOperatorRenew(args *cli.Args) int {
	if len(args.Positional) < 3 {
		cli.Usagef("operator renew needs a name: the operator whose certificate to renew")
	}
	name := args.Positional[2]
	within, err := time.ParseDuration(args.Flag("within", "720h"))
	if err != nil || within <= 0 {
		cli.Usagef("--within %q is not a positive duration", args.Flag("within", ""))
	}
	lifetime, err := time.ParseDuration(args.Flag("lifetime", "2160h"))
	if err != nil || lifetime <= 0 {
		cli.Usagef("--lifetime %q is not a positive duration", args.Flag("lifetime", ""))
	}
	if lifetime <= within {
		cli.Usagef("--lifetime %s is not longer than --within %s, so every renewal would be due again at once",
			args.Flag("lifetime", "2160h"), args.Flag("within", "720h"))
	}
	h := openHub(args, false)
	issuer, pq := h.issuingCA(), h.pqCA()
	now := time.Now()
	for _, ca := range []*pki.CA{issuer, pq} {
		if ca != nil && now.Add(lifetime).After(ca.Cert.NotAfter) {
			cli.Usagef("--lifetime %s runs past the CA %q, which expires %s; "+
				"an operator certificate cannot outlive what signed it",
				args.Flag("lifetime", "2160h"), ca.Cert.Subject.CommonName, ca.Cert.NotAfter.UTC().Format(time.RFC3339))
		}
	}
	base := args.Flag("out", "")
	if base == "" {
		base = h.files.Path("operator-" + name)
	}

	classical, err := readOperatorHalf(base, name)
	if err != nil {
		cli.Fatalf("%v; `halostat-hub keys operator create %s` makes a pair", err, name)
	}
	// Renewing keeps the key, so a key this build would not make is one it
	// must not certify again: a 0.2.0 operator's P-256 key came back as a
	// fresh 90-day certificate, called P-384, that the hub refuses once
	// GODEBUG=tlsauth=all comes out (the 0.2.0 upgrade run, 2026-12-24).
	if _, err := pki.AlgorithmOf(classical.key); err != nil {
		cli.Fatalf("operator %s's key, %s.key, is not one this build certifies (%v); renew keeps the key, so it renews nothing here. "+
			"`halostat-hub keys operator create %s` replaces the pair with a new P-384 one; whatever presents the old pair needs the new one",
			name, base, err, name)
	}
	pqBase := pki.OperatorPQBase(base)
	var mldsa *operatorHalf
	if pq != nil {
		mldsa, err = readOperatorHalf(pqBase, name)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			cli.Fatalf("%v", err)
		}
	}

	why := dueBecause(classical, issuer, within, now, "the P-384 certificate")
	if why == "" && pq != nil {
		if mldsa == nil {
			why = "there is no ML-DSA-87 certificate, and the hub has an ML-DSA-87 CA"
		} else {
			why = dueBecause(mldsa, pq, within, now, "the ML-DSA-87 certificate")
		}
	}
	if why == "" {
		fmt.Printf("operator  %s\n", name)
		fmt.Printf("current   %s, expires %s\n", base+".crt", classical.cert.NotAfter.UTC().Format(time.RFC3339))
		if mldsa != nil {
			fmt.Printf("current   %s, expires %s\n", pqBase+".crt", mldsa.cert.NotAfter.UTC().Format(time.RFC3339))
		}
		fmt.Println("nothing to renew")
		return 0
	}

	der, err := issuer.IssueOperator(classical.key, name, lifetime)
	if err != nil {
		cli.Fatalf("%v", err)
	}
	// Everything is issued before anything is written, and written in one
	// WriteAll, as `create` does (5.866.1). Each renewed certificate keeps
	// its key, so it agrees with the key beside it whenever a reader looks;
	// what one call buys here is the new ML-DSA-87 pair's key and
	// certificate renamed back to back, and no P-384 certificate renewed
	// beside an ML-DSA-87 one that then failed to issue.
	files := []atomicfile.File{{Path: base + ".crt", Data: pki.EncodeCert(der), Mode: 0o644}}
	pqDone := ""
	if pq != nil {
		if mldsa == nil {
			pqFiles, err := operatorPQFiles(pq, name, lifetime, pqBase)
			if err != nil {
				cli.Fatalf("issuing the ML-DSA-87 certificate: %v; nothing was written", err)
			}
			files = append(files, pqFiles...)
			pqDone = "issued    " + pqBase + ".crt, new key"
		} else {
			pqDER, err := pq.IssueOperatorPQ(mldsa.key, name, lifetime)
			if err != nil {
				cli.Fatalf("issuing the ML-DSA-87 certificate: %v; nothing was written", err)
			}
			files = append(files, atomicfile.File{Path: pqBase + ".crt", Data: pki.EncodeCert(pqDER), Mode: 0o644})
			pqDone = "renewed   " + pqBase + ".crt, same key"
		}
	}
	if err := replaceOperatorFiles(files...); err != nil {
		cli.Fatalf("%v", err)
	}
	fmt.Printf("operator  %s\n", name)
	fmt.Printf("because   %s\n", why)
	fmt.Printf("renewed   %s, same key\n", base+".crt")
	if pqDone != "" {
		fmt.Println(pqDone)
	}
	fmt.Printf("expires   %s\n", now.Add(lifetime).UTC().Format(time.RFC3339))
	return 0
}

// operatorHalf is one of an operator's pairs, read back.
type operatorHalf struct {
	cert *x509.Certificate
	key  crypto.Signer
}

// readOperatorHalf reads base.crt and base.key, and refuses anything that
// is not this operator's certificate with the key that matches it: renew
// keeps the key, so a mismatched one would be certified as the operator.
// A pair absent altogether answers fs.ErrNotExist.
func readOperatorHalf(base, name string) (*operatorHalf, error) {
	raw, err := atomicfile.Read(base + ".crt")
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("no operator certificate at %s: %w", base+".crt", err)
		}
		return nil, err
	}
	cert, err := pki.DecodeCert(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %v", base+".crt", err)
	}
	if owner, err := pki.OperatorFromCert(cert); err != nil || owner != name {
		return nil, fmt.Errorf("%s is not operator %s's certificate", base+".crt", name)
	}
	keyPEM, err := atomicfile.Read(base + ".key")
	if err != nil {
		return nil, fmt.Errorf("the key beside %s: %w", base+".crt", err)
	}
	key, err := pki.DecodeKey(keyPEM)
	if err != nil {
		return nil, fmt.Errorf("%s: %v", base+".key", err)
	}
	if pub, ok := key.Public().(interface{ Equal(crypto.PublicKey) bool }); !ok || !pub.Equal(cert.PublicKey) {
		return nil, fmt.Errorf("%s does not match %s, so it is not renewed: a half-finished create? run `keys operator create %s` again",
			base+".key", base+".crt", name)
	}
	return &operatorHalf{cert: cert, key: key}, nil
}

// dueBecause says why half must be renewed, or "" when it need not be.
func dueBecause(half *operatorHalf, ca *pki.CA, within time.Duration, now time.Time, what string) string {
	if err := half.cert.CheckSignatureFrom(ca.Cert); err != nil {
		return what + " is not signed by the hub's current CA for it"
	}
	if left := half.cert.NotAfter.Sub(now); left < within {
		return fmt.Sprintf("%s has %s left, less than --within", what, left.Round(time.Hour))
	}
	return ""
}
