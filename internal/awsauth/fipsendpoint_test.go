package awsauth

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"

	"github.com/halostat/halostat/internal/fips"
)

// The FIPS endpoint follows FIPS mode, and the SDKs' variable overrides
// it either way. DIVERGENCE 5.796.
func TestUseFIPSEndpointFollowsFIPSModeAndTheVariable(t *testing.T) {
	env := func(v string) func(string) string {
		return func(name string) string {
			if name == UseFIPSEnv {
				return v
			}
			return ""
		}
	}
	cases := []struct {
		value string
		want  bool
	}{
		{"", fips.Restricted()},
		{"true", true},
		{"TRUE", true},
		{"false", false},
		{" False ", false},
	}
	for _, c := range cases {
		if got, err := UseFIPSEndpoint(env(c.value)); err != nil || got != c.want {
			t.Errorf("%s=%q: %v, %v; want %v", UseFIPSEnv, c.value, got, err, c.want)
		}
	}
	for _, v := range []string{"1", "yes", "on"} {
		if _, err := UseFIPSEndpoint(env(v)); err == nil {
			t.Errorf("%s=%q was read as a choice", UseFIPSEnv, v)
		}
	}
}

// STS is reached at sts-fips in FIPS mode: it is the exchange that
// carries the long-lived key's signature.
func TestTheSTSEndpointIsTheFIPSOneInFIPSMode(t *testing.T) {
	want := "https://sts.us-west-2.amazonaws.com/"
	if fips.Restricted() {
		want = "https://sts-fips.us-west-2.amazonaws.com/"
	}
	p := &Provider{Region: "us-west-2", Environ: func(string) string { return "" }}
	if got, err := p.stsEndpoint(); err != nil || got != want {
		t.Errorf("in this build's mode: %s, %v; want %s", got, err, want)
	}
	p.Environ = func(name string) string {
		if name == UseFIPSEnv {
			return "true"
		}
		return ""
	}
	if got, _ := p.stsEndpoint(); got != "https://sts-fips.us-west-2.amazonaws.com/" {
		t.Errorf("asked for FIPS: %s", got)
	}
	p.Environ = func(name string) string {
		if name == UseFIPSEnv {
			return "maybe"
		}
		return ""
	}
	if _, err := p.stsEndpoint(); err == nil {
		t.Error("an unreadable AWS_USE_FIPS_ENDPOINT chose an endpoint")
	}
}

// A FIPS host that does not resolve is explained; anything else is not
// touched.
func TestAMissingFIPSHostSaysWhatToDo(t *testing.T) {
	notFound := fmt.Errorf("dial: %w", &net.DNSError{Err: "no such host", Name: "sts-fips.eu-west-1.amazonaws.com", IsNotFound: true})
	got := ExplainFIPSHost(notFound, "sts-fips.eu-west-1.amazonaws.com")
	for _, want := range []string{"no FIPS endpoint", "AWS_USE_FIPS_ENDPOINT=false", "sts-fips.eu-west-1"} {
		if !strings.Contains(got.Error(), want) {
			t.Errorf("the explanation does not say %q: %v", want, got)
		}
	}
	if !errors.Is(got, notFound) {
		t.Error("the explanation lost the error it explains")
	}
	if ExplainFIPSHost(notFound, "sts.eu-west-1.amazonaws.com") != notFound {
		t.Error("a standard host's error was rewritten")
	}
	refused := errors.New("connection refused")
	if ExplainFIPSHost(refused, "sts-fips.us-west-2.amazonaws.com") != refused {
		t.Error("an error that is not a missing host was rewritten")
	}
}
