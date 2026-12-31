package builtin

import (
	"fmt"
	"strings"
	"testing"

	"github.com/halostat/halostat/internal/exec"
)

// The passphrase never comes back in an error from mac_keychain.install:
// not in a timeout, which quotes the command line with -P in it, and not
// in what `security` printed (finding 126 of the 2026-12-10 audit,
// DIVERGENCE 5.956).
func TestAKeychainInstallErrorDoesNotQuoteThePassphrase(t *testing.T) {
	const secret = "p12-passphrase-not-real"
	argv := []string{"security", "import", "/tmp/cert.p12", "-P", secret}
	cmd := exec.Command{Argv: argv}.String()
	lookup := func(name string) string { return "/usr/bin/" + name }

	timedOut := &exec.Context{Lookup: lookup, Runner: &exec.RecordingRunner{
		Errors: map[string]error{cmd: fmt.Errorf("%s timed out and was killed", cmd)},
	}}
	err := macKeychainInstall(timedOut, "/tmp/cert.p12", secret, "", false, nil)
	if err == nil || strings.Contains(err.Error(), secret) || !strings.Contains(err.Error(), "timed out") {
		t.Errorf("a timed-out install said %v", err)
	}

	echoed := &exec.Context{Lookup: lookup, Runner: &exec.RecordingRunner{
		Responses: map[string]exec.Result{cmd: {Code: 1, Stderr: "bad passphrase " + secret + "\n"}},
	}}
	err = macKeychainInstall(echoed, "/tmp/cert.p12", secret, "", false, nil)
	if err == nil || strings.Contains(err.Error(), secret) {
		t.Errorf("a refused install said %v", err)
	}
}
