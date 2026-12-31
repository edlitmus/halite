package main

import (
	"context"
	"crypto/x509"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/halostat/halostat/internal/atomicfile"
	"github.com/halostat/halostat/internal/cli"
	"github.com/halostat/halostat/internal/config"
	"github.com/halostat/halostat/internal/doctor"
	"github.com/halostat/halostat/internal/fips"
	"github.com/halostat/halostat/internal/pki"
	"github.com/halostat/halostat/internal/redact"
)

// runDoctor checks this service and says what to fix.
//
// The API had no `doctor`, and so nothing checked the three certificates
// it depends on: the one it presents to callers, the operator certificate
// it presents to the hub, and the CA it verifies the hub with. The hub's
// own `doctor` does not cover them -- they are named in `api.yaml`, which
// is another service's configuration -- so the gap was not one the hub
// could close. DIVERGENCE 5.160.
//
// Nothing here changes anything and nothing starts a listener: it reads
// the same configuration and the same directories `serve` would, which is
// what makes it safe to run against a service that is already running.
func runDoctor(args *cli.Args) int {
	root := args.Flag("root", config.DefaultRoot)
	path := args.Flag("config", "")
	cfg, loadErr := config.Load(config.API, config.LoadOptions{
		Path: path, Root: root, AllowMissing: true,
	})
	if cfg == nil {
		// Without a configuration there is nothing to check against, and
		// reporting three skips would hide the one fact that matters.
		fmt.Fprintf(os.Stderr, "halostat-api doctor: %v\n", loadErr)
		return 1
	}
	shown := path
	if shown == "" {
		shown = root
	}

	report := doctor.Run(context.Background(), doctor.RoleAPI, []doctor.Check{
		doctor.ConfigValidity(shown, loadErr, cfg.Warnings, doctor.Running{
			// The running API records no digest of what it started with, and
			// this command is another process. It used to say "matches what
			// this process is running", which was true of the doctor and of
			// nothing an operator meant (DIVERGENCE 5.589).
			Basis: "the running API records nothing to compare it with",
		}),
		apiCertificateCheck(args, cfg),
		apiConnectivityCheck(args, cfg),
		apiFIPSCheck(),
	})

	// `nested` is this command's default, as it is for `token` and
	// `account`: halostat-api has never had the hub's "summary" sentinel,
	// so there is no word here that ParseFormat does not know.
	format, err := cli.ParseFormat(args.Flag("out", "nested"))
	if err != nil {
		cli.Usagef("%v", err)
	}
	secrets := doctorSecrets(cfg)
	cli.Redact = secrets.Scrub
	if err := writeDoctor(os.Stdout, report, format, shown, secrets); err != nil {
		cli.Fatalf("%v", err)
	}
	return report.ExitCode()
}

// doctorSecrets is the redactor this report is scrubbed with: the
// configured values whose names say they are secret, as `serve` seeds
// its own.
//
// The hub's and the node's doctors scrub what they print, both ways
// they print it, because a check prints what it found. This one did not.
// No check here reads a secret, and none of a set of malformed
// configurations carrying one got it into the report -- so this is not a
// leak that was seen, but the one output of the three programs that SPEC
// 26.1's "scrubbed at the sink" did not cover. DIVERGENCE 5.223.
func doctorSecrets(cfg *config.Config) *redact.Set {
	secrets := redact.New()
	for _, v := range cfg.SecretValues() {
		secrets.AddTree(v)
	}
	return secrets
}

// writeDoctor prints the report, scrubbed, in the format asked for.
func writeDoctor(w io.Writer, report doctor.Report, format cli.Format, shown string, secrets *redact.Set) error {
	if format == cli.JSON || format == cli.YAML {
		return cli.Write(w, secrets.ScrubValue(doctor.Value(report)), format, 0)
	}
	_, err := fmt.Fprint(w, secrets.Scrub(fmt.Sprintf("halostat-api doctor — %s\n\n", shown)+report.Text()))
	return err
}

// apiCertificateCheck covers all three certificates this service holds.
//
// Three, and they do not share a clock. The serving certificate is
// whatever the operator put in `tls_cert` -- often a long-lived
// self-signed one, since callers are configured with it by hand -- while
// the operator certificate it presents to the hub is issued by
// `keys operator create` with a 720h default and reissued in one command.
// Checking them against a single window would mean either nagging about
// the first or missing the second. Same reasoning as the hub's, 5.159.
func apiCertificateCheck(args *cli.Args, cfg *config.Config) doctor.Check {
	const servingNotice = 30 * 24 * time.Hour
	const operatorNotice = 7 * 24 * time.Hour

	files, filesErr := apiFiles(args, cfg)
	if filesErr != nil {
		cli.Fatalf("%v", filesErr)
	}
	certs := map[string]doctor.Expected{}

	// The serving certificate is named by path rather than by the pki
	// layout, because an operator may point `tls_cert` anywhere -- at a
	// certificate from their own CA, or at one this hub issued.
	// And its ML-DSA-87 one, `tls_cert_mldsa87`, served beside it to a client
	// that asks for that chain, on the same clock (DIVERGENCE 5.804.7).
	for label, p := range map[string]string{
		"the certificate this service presents":           args.Flag("tls-cert", cfg.String("tls_cert", "")),
		"the ML-DSA-87 certificate this service presents": cfg.String("tls_cert_mldsa87", ""),
	} {
		if p == "" {
			continue
		}
		cert, err := readCertFile(p)
		switch {
		case err != nil:
			certs[label] = doctor.Expected{
				Kind: doctor.APIServingCertificate, Unreadable: err, WarnWithin: servingNotice,
			}
		default:
			certs[label] = doctor.Expected{
				Kind: doctor.APIServingCertificate, Cert: cert, WarnWithin: servingNotice,
			}
		}
	}

	// The operator certificate this service authenticates to the hub
	// with, under whatever name `api_operator` or `--as` gives it. An
	// expired one is the failure this whole exercise started from: the
	// hub refuses the handshake and every request through the API stops,
	// while the certificate sits on disk looking present.
	name := args.Flag("as", cfg.String("api_operator", "api"))
	operatorFile := pki.OperatorCertFile(name)
	operatorLabel := "the operator certificate for " + name
	if p := args.Flag("cert", ""); p != "" {
		cert, err := readCertFile(p)
		if err == nil {
			certs[operatorLabel] = doctor.Expected{
				Kind: doctor.APIOperatorCertificate, Cert: cert, WarnWithin: operatorNotice,
			}
		} else {
			certs[operatorLabel] = doctor.Expected{
				Kind: doctor.APIOperatorCertificate, Unreadable: err, WarnWithin: operatorNotice,
			}
		}
	} else if files.Exists(operatorFile) {
		cert, err := files.ReadCert(operatorFile)
		if err != nil {
			certs[operatorLabel] = doctor.Expected{
				Kind: doctor.APIOperatorCertificate, Unreadable: err, WarnWithin: operatorNotice,
			}
		} else {
			certs[operatorLabel] = doctor.Expected{
				Kind: doctor.APIOperatorCertificate, Cert: cert, WarnWithin: operatorNotice,
			}
		}
	} else {
		// Named by the configuration and not on disk. This service
		// cannot reach the hub without it, so it fails rather than
		// being skipped: `serve` would exit on the same file.
		certs[operatorLabel] = doctor.Expected{
			Kind:       doctor.APIOperatorCertificate,
			Absence:    doctor.Fail,
			WarnWithin: operatorNotice,
			AbsentDetail: "there is no operator certificate for " + name + " at " +
				files.Path(operatorFile) + ", so this service cannot authenticate to the hub",
		}
	}

	// The ML-DSA-87 operator certificate beside it, when there is one: the
	// API presents it on the hub's ML-DSA-87 chain (DIVERGENCE 5.804.8), and
	// it expires on its own. Absent is not reported; it is optional.
	pqFile := files.Path(pki.OperatorPQBase(pki.OperatorPrefix+name) + ".crt")
	if p := args.Flag("cert", ""); p != "" {
		pqFile = pki.OperatorPQBase(strings.TrimSuffix(p, ".crt")) + ".crt"
	}
	if _, err := os.Stat(pqFile); err == nil {
		label := "the ML-DSA-87 operator certificate for " + name
		cert, err := readCertFile(pqFile)
		if err != nil {
			certs[label] = doctor.Expected{
				Kind: doctor.APIOperatorCertificate, Unreadable: err, WarnWithin: operatorNotice,
			}
		} else {
			certs[label] = doctor.Expected{
				Kind: doctor.APIOperatorCertificate, Cert: cert, WarnWithin: operatorNotice,
			}
		}
	}

	// The CA this service verifies the hub with.
	// A set during a CA rotation (SPEC 7.5): each CA expires on its own,
	// so each is reported (DIVERGENCE 5.787).
	if files.Exists(pki.CACertFile) {
		cas, err := files.ReadCAs(pki.CACertFile)
		switch {
		case err != nil:
			certs["the hub's CA"] = doctor.Expected{
				Kind: doctor.EnrollmentCA, Unreadable: err, WarnWithin: servingNotice,
			}
		case len(cas) == 1:
			certs["the hub's CA"] = doctor.Expected{
				Kind: doctor.EnrollmentCA, Cert: cas[0], WarnWithin: servingNotice,
			}
		default:
			// Named with a fingerprint, as the hub's check is (5.835): two
			// CAs begun on one day share a common name, and a key of the
			// name alone let the later overwrite the earlier.
			for _, ca := range cas {
				certs["the hub's CA "+pki.Names([]*x509.Certificate{ca})] = doctor.Expected{
					Kind: doctor.EnrollmentCA, Cert: ca, WarnWithin: servingNotice,
				}
			}
		}
	}
	return doctor.CertificateExpiry(certs, time.Now())
}

// readCertFile reads a certificate named by a configured path rather than
// by the pki layout.
// atomicfile.Read, because `keys operator create` and `renew` replace
// these files by rename, and on Windows a plain read refuses the rename
// it meets.
func readCertFile(path string) (*x509.Certificate, error) {
	raw, err := atomicfile.Read(path)
	if err != nil {
		return nil, err
	}
	return pki.DecodeCert(raw)
}

// apiConnectivityCheck asks the hub whether it is there.
//
// The API is a hub client and nothing it serves works without one, so
// "the hub answers" is the second question an operator has after "does my
// configuration load".
func apiConnectivityCheck(args *cli.Args, cfg *config.Config) doctor.Check {
	address := args.Flag("hub", cfg.String("hub", ""))
	return doctor.Connectivity(address, func(ctx context.Context) (string, time.Duration, error) {
		s := &service{cfg: cfg, root: args.Flag("root", config.DefaultRoot)}
		client, err := hubClient(s, args)
		if err != nil {
			// The certificate check reports the same material in its own
			// row, so this says why the probe could not be made rather
			// than repeating the remedy.
			return "", 0, err
		}
		started := time.Now()
		answer, err := client.Health(ctx)
		return answer, time.Since(started), err
	})
}

// apiFIPSCheck is the hub's check with this process's own build in it.
func apiFIPSCheck() doctor.Check {
	state := doctor.FIPSState{
		Artifact: fips.Artifact(),
		Enabled:  fips.Enabled(),
		Enforced: fips.Enforced(),
		Module:   fips.Module(),
		Platform: runtime.GOOS,
	}
	on, ok, why := fips.KernelMode()
	if ok {
		state.Kernel = &on
	} else {
		state.NoKernel = why
	}
	return doctor.FIPSConsistency(state)
}
