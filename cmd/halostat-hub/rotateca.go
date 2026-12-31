package main

import (
	"crypto/ecdsa"
	"crypto/x509"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/halostat/halostat/internal/cli"
	"github.com/halostat/halostat/internal/keystore"
	"github.com/halostat/halostat/internal/pki"
)

var rotateCAUsage = `halostat-hub keys rotate-ca — replace the enrollment CA without re-enrolling (SPEC 7.5)

  keys rotate-ca begin     make a new CA and trust it beside the old one
  keys rotate-ca status    where every node stands
  keys rotate-ca switch    issue from the new CA
  keys rotate-ca finish    stop trusting the old CA
  keys rotate-ca abort     abandon a rotation that has not switched

begin flags:
  --key-algorithm <a>  the new CA's key, default key_algorithm (ecdsa-p384)
  --lifetime <dur>     the new CA's life, default 87600h (ten years)

switch and finish flags:
  --force              go ahead although nodes would be cut off; status
                       names them

status flags:
  --out <format>       summary (default), json, yaml

Run them on the hub, beside the running hub: each phase is written to the
PKI directory under the key store's lock, and the running hub takes it up
within seconds, asking every connected node to renew. The runbook is in
the operations guide, "Rotating the enrollment CA".
`

// outsideCertsWarning is said by `status` and by `finish`: the hub counts
// what is in its PKI directory and has no record of anything else (5.837).
const outsideCertsWarning = "not counted: any certificate signed by the enrollment CA and kept outside pki_dir " +
	"(a metrics scraper's client certificate, say). Reissue those BEFORE `finish`, which stops trusting the old CA."

// runRotateCA is `keys rotate-ca`. Its subcommands are the phases of
// pki.BeginRotation and the rest; what decides whether a phase is safe is
// the key store (keystore.Authority.RotationProgress), which is why this
// is a hub command and not a pki tool.
func runRotateCA(args *cli.Args) int {
	rest := args.Positional[1:]
	if len(rest) == 0 {
		fmt.Fprint(os.Stderr, rotateCAUsage)
		return cli.ExitUsage
	}
	switch rest[0] {
	case "help", "--help", "-h":
		fmt.Print(rotateCAUsage)
		return 0
	case "begin", "status", "switch", "finish", "abort":
	default:
		fmt.Fprintf(os.Stderr, "halostat-hub keys rotate-ca: unknown phase %q\n\n%s", rest[0], rotateCAUsage)
		return cli.ExitUsage
	}
	h := openHub(args, false)
	switch rest[0] {
	case "begin":
		return rotateBegin(h, args)
	case "status":
		return rotateStatus(h, args)
	case "switch":
		return rotateSwitch(h, args)
	case "finish":
		return rotateFinish(h, args)
	default:
		return rotateAbort(h)
	}
}

func rotateBegin(h *hubContext, args *cli.Args) int {
	alg, err := pki.ParseKeyAlgorithm(args.Flag("key-algorithm", h.cfg.String("key_algorithm", string(pki.ECDSAP384))))
	if err != nil {
		cli.Usagef("%v", err)
	}
	lifetime := 10 * 365 * 24 * time.Hour
	if v := args.Flag("lifetime", ""); v != "" {
		if lifetime, err = time.ParseDuration(v); err != nil || lifetime <= 0 {
			cli.Usagef("--lifetime %q is not a positive duration", v)
		}
	}
	now := time.Now()
	var next *pki.CA
	err = h.store.Locked(func() error {
		var err error
		_, next, err = h.files.BeginRotation(alg, rotationCAName(now), lifetime, now)
		return err
	})
	if err != nil {
		cli.Fatalf("%v", err)
	}
	set, err := h.files.LoadCASet(nil)
	if err != nil {
		cli.Fatalf("%v", err)
	}
	fmt.Printf("began a CA rotation: the hub trusts both CAs and still issues from the old one\n\n")
	printCA("old", set.Issuer.Cert)
	printCA("new", next.Cert)
	fmt.Printf("\nThe running hub asks every connected node to renew, which sends it the new CA.\n" +
		"Copy ca.crt to every halostat-api that verifies against it.\n" +
		"Then `keys rotate-ca status` until no node is unsent, and `keys rotate-ca switch`.\n")
	return 0
}

// rotationCAName names the CA `begin` makes by the UTC second it was made.
// It was the date alone, so a rotation begun on the day of an earlier one
// made a CA named as the one it replaced, and `begin`, `status` and the
// trust lists named one CA twice (DIVERGENCE 5.834.1, issue 1067). Nothing
// matches a CA by name -- certificates find their CA by key identifier --
// so the name is for the operator, and is what they read.
func rotationCAName(now time.Time) string {
	return "halostat enrollment CA " + now.UTC().Format("2006-01-02 15:04:05") + " UTC"
}

func printCA(label string, c *x509.Certificate) {
	fp, _ := pki.FingerprintCert(c)
	alg := fmt.Sprintf("%T", c.PublicKey)
	if k, ok := c.PublicKey.(*ecdsa.PublicKey); ok {
		alg = "ECDSA " + k.Curve.Params().Name
	}
	fmt.Printf("  %-4s %q  %s  %s  expires %s\n", label+":", c.Subject.CommonName, alg, fp,
		c.NotAfter.UTC().Format("2006-01-02"))
}

// rotationView is `status`, and its JSON.
type rotationView struct {
	Phase   string   `json:"phase"`
	Issuer  string   `json:"issuer"`
	Trusted []string `json:"trusted"`
	// Ignored is what ca.crt holds that is not an enrollment CA, such as
	// the ML-DSA-87 CA (pki.CASet.Ignored, DIVERGENCE 5.864).
	Ignored []string `json:"ignored,omitempty"`
	keystore.RotationProgress
	// HubCertFromOld and Operators are what this command can see beyond
	// the key store: the hub's own certificate, and the operator
	// certificates in the PKI directory. An operator certificate written
	// elsewhere with --out is not seen; whoever holds one renews it.
	HubCertFromOld bool     `json:"hub_cert_from_old,omitempty"`
	Operators      []string `json:"operators_from_old,omitempty"`
	// NotCounted is outsideCertsWarning while the old CA is still trusted,
	// so a script reading the JSON is told what `finish` would cut off.
	NotCounted string `json:"not_counted,omitempty"`
	Next       string `json:"next"`
}

func rotationState(h *hubContext) (*pki.CASet, *rotationView) {
	set, err := h.files.LoadCASet(nil)
	if err != nil {
		cli.Fatalf("%v", err)
	}
	p, err := h.auth.RotationProgress(set)
	if err != nil {
		cli.Fatalf("%v", err)
	}
	v := &rotationView{Phase: "none", Issuer: set.Issuer.Cert.Subject.CommonName, RotationProgress: *p}
	for _, c := range set.Trusted {
		v.Trusted = append(v.Trusted, c.Subject.CommonName)
	}
	for _, c := range set.Ignored {
		v.Ignored = append(v.Ignored, c.Subject.CommonName)
	}
	if set.Rotation != nil {
		v.Phase = set.Rotation.Phase
	}
	issuer := pki.KeyID(set.Issuer.Cert)
	now := time.Now()
	if cert, err := h.files.ReadCert(pki.HubCertFile); err == nil && now.Before(cert.NotAfter) && pki.IssuerID(cert) != issuer {
		v.HubCertFromOld = true
	}
	for _, name := range h.files.OperatorNames() {
		cert, err := h.files.ReadCert(pki.OperatorCertFile(name))
		if err == nil && now.Before(cert.NotAfter) && pki.IssuerID(cert) != issuer {
			v.Operators = append(v.Operators, name)
		}
	}
	if set.Rotation != nil {
		v.NotCounted = outsideCertsWarning
	}
	switch {
	case set.Rotation == nil:
		v.Next = "no rotation is in progress; `keys rotate-ca begin` starts one"
	case set.Rotation.Phase == pki.RotationTrust && len(v.Unsent) > 0:
		v.Next = fmt.Sprintf("wait: %d of %d nodes have not been sent the new CA, and would refuse the hub after `switch`", len(v.Unsent), v.Live)
	case set.Rotation.Phase == pki.RotationTrust:
		v.Next = "every node has the new CA: `keys rotate-ca switch`"
	case len(v.OldIssuer) > 0 || v.HubCertFromOld || len(v.Operators) > 0:
		v.Next = fmt.Sprintf("wait: %d nodes, %d operators and %s still hold certificates from the old CA, which `finish` would stop trusting",
			len(v.OldIssuer), len(v.Operators), map[bool]string{true: "the hub", false: "not the hub"}[v.HubCertFromOld])
	default:
		v.Next = "nothing holds a certificate from the old CA: `keys rotate-ca finish`"
	}
	return set, v
}

func rotateStatus(h *hubContext, args *cli.Args) int {
	_, v := rotationState(h)
	if args.Flag("out", "summary") != "summary" {
		return writeOut(args, v)
	}
	fmt.Printf("rotation: %s\nissues from: %q\ntrusts: %s\n", v.Phase, v.Issuer, quoteAll(v.Trusted))
	if len(v.Ignored) > 0 {
		fmt.Printf("ignored in ca.crt, not an enrollment CA: %s (remove them from the file)\n", quoteAll(v.Ignored))
	}
	fmt.Printf("nodes with a live certificate: %d\n", v.Live)
	fmt.Printf("  not yet sent the hub's CAs: %d%s\n", len(v.Unsent), some(v.Unsent))
	fmt.Printf("  holding a certificate from another CA: %d%s\n", len(v.OldIssuer), some(v.OldIssuer))
	if v.HubCertFromOld {
		fmt.Println("the hub's own certificate is from the old CA (the running hub renews it after `switch`)")
	}
	if len(v.Operators) > 0 {
		fmt.Printf("operator certificates from the old CA: %s\n", strings.Join(v.Operators, ", "))
	}
	if v.NotCounted != "" {
		fmt.Println(v.NotCounted)
	}
	fmt.Printf("next: %s\n", v.Next)
	return 0
}

// some lists up to ten names, for a line that has already given the count.
func some(names []string) string {
	if len(names) == 0 {
		return ""
	}
	if len(names) > 10 {
		return " (" + strings.Join(names[:10], ", ") + ", ...)"
	}
	return " (" + strings.Join(names, ", ") + ")"
}

func quoteAll(names []string) string {
	q := make([]string, len(names))
	for i, n := range names {
		q[i] = fmt.Sprintf("%q", n)
	}
	return strings.Join(q, ", ")
}

// rotateSwitch makes the new CA the issuer. It is refused while any node
// with a live certificate has not been sent the new CA: the hub's own
// certificate is the new CA's within seconds of the switch, and such a
// node refuses the hub from then on -- a lockout it cannot recover from
// without enrolling again, because it cannot reach the hub to be sent the
// CA it lacks.
func rotateSwitch(h *hubContext, args *cli.Args) int {
	// The check is made before the lock, which issuance takes and the
	// key store's own reads take too. Nothing that happens between the
	// check and the switch can make it wrong: a certificate issued in
	// that window goes out with the bundle the check is about.
	set, v := rotationState(h)
	if set.Rotation == nil || set.Rotation.Phase != pki.RotationTrust {
		cli.Fatalf("there is no rotation waiting to switch (phase %s)", v.Phase)
	}
	if len(v.Unsent) > 0 && !args.Bool("force", false) {
		cli.Fatalf("%d of %d nodes have not been sent the new CA%s, and each would refuse the hub "+
			"once its certificate is the new CA's: it cannot reach the hub to be sent it, and would have to "+
			"enroll again. Wait for them (`keys rotate-ca status`), or delete the ones that are gone; "+
			"--force switches anyway", len(v.Unsent), v.Live, some(v.Unsent))
	}
	if err := h.store.Locked(func() error {
		_, err := h.files.SwitchRotation(time.Now())
		return err
	}); err != nil {
		cli.Fatalf("%v", err)
	}
	set, err := h.files.LoadCASet(nil)
	if err != nil {
		cli.Fatalf("%v", err)
	}
	fmt.Println("switched: the hub issues from the new CA, and still trusts the old one")
	printCA("now", set.Issuer.Cert)
	fmt.Printf("\nThe running hub renews its own certificate and asks every connected node to renew.\n" +
		"A node enrolling from now on pins the new CA's fingerprint (`keys fingerprint`).\n" +
		"Then `keys rotate-ca status` until nothing holds the old CA's certificates, and `keys rotate-ca finish`.\n")
	return 0
}

// rotateFinish stops trusting the old CA. Refused while anything this
// command can see still holds a live certificate the old CA issued: a
// node, the hub itself, or an operator certificate in the PKI directory.
func rotateFinish(h *hubContext, args *cli.Args) int {
	// Checked before the lock, as switch is: a certificate issued after
	// the check is the new CA's, which finish keeps.
	set, v := rotationState(h)
	if set.Rotation == nil || set.Rotation.Phase != pki.RotationSwitched {
		cli.Fatalf("there is no switched rotation to finish (phase %s)", v.Phase)
	}
	if v.HubCertFromOld {
		// Not forceable: a hub whose own certificate the old CA issued
		// would be refused by every node the moment they dropped it.
		cli.Fatalf("the hub's own certificate (%s) is still the old CA's; the running hub renews it "+
			"within seconds of `switch`, so it is not running, or cannot write it", h.files.Path(pki.HubCertFile))
	}
	if (len(v.OldIssuer) > 0 || len(v.Operators) > 0) && !args.Bool("force", false) {
		cli.Fatalf("%d nodes%s and %d operator certificates (%s) still hold certificates from the old CA, "+
			"which the hub would stop accepting. Wait for them (`keys rotate-ca status`), issue the operators again "+
			"(`keys operator create`), or delete what is gone; --force finishes anyway",
			len(v.OldIssuer), some(v.OldIssuer), len(v.Operators), strings.Join(v.Operators, ", "))
	}
	// Said before the old CA is dropped, not after: the hub cannot count a
	// certificate kept outside pki_dir, so this line is the operator's only
	// prompt. It does not wait for an answer, because finish runs from
	// scripts; --force is not needed to proceed.
	fmt.Println(outsideCertsWarning)
	if err := h.store.Locked(h.files.FinishRotation); err != nil {
		cli.Fatalf("%v", err)
	}
	fmt.Printf("finished: the hub trusts only the new CA; the old one is in %s\n"+
		"The running hub asks every connected node to renew, which drops the old CA from what it trusts.\n"+
		"Copy ca.crt to every halostat-api that verifies against it.\n", h.files.Path(pki.CARetiredFile))
	return 0
}

func rotateAbort(h *hubContext) int {
	if err := h.store.Locked(h.files.AbortRotation); err != nil {
		cli.Fatalf("%v", err)
	}
	fmt.Println("aborted: the hub trusts only the CA it issues from, and the new CA's key is gone. " +
		"A node that was sent both goes on trusting the new one, which can no longer sign anything, " +
		"until the hub asks it to renew and sends it the one CA.")
	return 0
}
