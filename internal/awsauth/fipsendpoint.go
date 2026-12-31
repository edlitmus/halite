package awsauth

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strings"

	"github.com/halostat/halostat/internal/fips"
)

// UseFIPSEnv is the variable every AWS SDK reads to choose the `-fips`
// endpoints. halostat reads the same one, so an operator who has set it
// for the AWS CLI on a machine has set it for halostat too.
const UseFIPSEnv = "AWS_USE_FIPS_ENDPOINT"

// UseFIPSEndpoint reports whether a client for an AWS service should
// reach the service's `-fips` host.
//
// In FIPS mode, yes; outside it, no. AWS_USE_FIPS_ENDPOINT overrides
// either way: `true` asks for the FIPS hosts from a default build, and
// `false` is the way out for a FIPS node in a region where AWS publishes
// no FIPS host for a service. Anything else is an error rather than a
// guess, because the guess would be about which endpoint a signed
// request goes to.
//
// Before DIVERGENCE 5.796 no client asked: every AWS host was the
// standard one, in FIPS mode too, and SPEC 27.4's FIPS claims stopped at
// halostat's own process while the KMS signature, the STS exchange, the
// secret and the state tree crossed a TLS endpoint AWS does not offer
// as FIPS-validated. Decided 2026-12-07: in FIPS mode use the FIPS host,
// and where there is none, refuse rather than fall back.
//
// getenv is nil for os.Getenv.
func UseFIPSEndpoint(getenv func(string) string) (bool, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	switch v := strings.ToLower(strings.TrimSpace(getenv(UseFIPSEnv))); v {
	case "":
		return fips.Restricted(), nil
	case "true":
		return true, nil
	case "false":
		return false, nil
	default:
		return false, fmt.Errorf("%s is %s; it must be true or false", UseFIPSEnv, Bounded(v))
	}
}

// FIPSService is the host label for a service's FIPS endpoint: `kms`
// becomes `kms-fips`, and so on for sts, secretsmanager and s3. That is
// the shape AWS uses for all four in every partition halostat reaches.
func FIPSService(service string, use bool) string {
	if use {
		return service + "-fips"
	}
	return service
}

// ExplainFIPSHost adds the way out to an error reaching a `-fips` host
// that does not resolve, and returns any other error unchanged.
//
// AWS publishes FIPS hosts for some services in some regions only: on
// 2026-12-07, from this project's lab, kms-fips resolved in every region
// tried and sts-fips, secretsmanager-fips and s3-fips only in the US,
// Canada and GovCloud regions, and the commercial S3 FIPS host had no
// path-style name. A table of that would go stale without anybody
// noticing, so the answer is read from DNS when a request is made: a
// FIPS host that does not exist fails to resolve, and this names the
// choice an operator has, rather than leaving `no such host`.
func ExplainFIPSHost(err error, host string) error {
	if err == nil || !strings.Contains(host, "-fips.") {
		return err
	}
	var dns *net.DNSError
	if !errors.As(err, &dns) || !dns.IsNotFound {
		return err
	}
	return fmt.Errorf("%w: AWS publishes no FIPS endpoint at %s, and in FIPS mode halostat does not "+
		"fall back to the standard one; set %s=false to use it, or name an endpoint explicitly",
		err, Bounded(host), UseFIPSEnv)
}
