package main

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/halostat/halostat/internal/job"
	"github.com/halostat/halostat/internal/jobsign"
)

// p384Line is a well-formed signer-key line, and mangled is that line
// cut short in the copy: still base64, and not a key.
func p384Line(t *testing.T, name string) (line, mangled string) {
	t.Helper()
	key, err := jobsign.GenerateKey("ecdsa-p384")
	if err != nil {
		t.Fatal(err)
	}
	line, err = jobsign.FormatSignerKey(name, &key.EC.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return line, line[:len(line)-8] + "AAAA"
}

func yamlList(setting string, lines ...string) string {
	out := setting + ":\n"
	for _, l := range lines {
		out += "  - '" + l + "'\n"
	}
	return out
}

// A line of `job_signer_keys` or `state_signer_keys` that is not a usable
// key is skipped with a warning, and the node starts. Both lists stopped
// the node until DIVERGENCE 5.793, and both are usually managed by the
// tree: a node stopped over one of their lines is one the highstate that
// corrects the line cannot reach.
//
// The real program, as an operator runs it, because the claim is that the
// node does not exit and the old path was cli.Fatalf, an os.Exit.
// `require_state_signature: warn` so that the state list is read at all --
// it is not, with the requirement off -- without the node then refusing
// to read the tree this call does not need.
func TestAMalformedSignerKeyDoesNotStopTheNode(t *testing.T) {
	good, mangled := p384Line(t, "ops")
	dir := t.TempDir()
	cfg := writeConfig(t, dir, "state_dir: "+filepath.Join(dir, "state")+"\n"+
		"cache_dir: "+filepath.Join(dir, "cache")+"\n"+
		"require_state_signature: warn\n"+
		yamlList("job_signer_keys", "typo", good)+
		yamlList("state_signer_keys", "typo not-base64!!", mangled))

	empty := t.TempDir()
	got := run(t, "call", "test.ping", "--out", "json", "--local",
		"--file-root", empty, "--pillar-root", empty, "--root", empty, "--config", cfg)
	if got.code != 0 || !strings.Contains(got.stdout, "true") {
		t.Fatalf("a node with malformed signer keys did not run test.ping: %+v", got)
	}
	for warning, want := range map[string]int{
		"a job signer key was skipped":   1,
		"a state signer key was skipped": 2,
	} {
		if n := strings.Count(got.stderr, warning); n != want {
			t.Errorf("%q said %d times, want %d:\n%s", warning, n, want, got.stderr)
		}
	}
}

// A node whose every `job_signer_keys` line was skipped refuses a job
// that needs a signature -- skipping fails closed -- and the refusal does
// not call the list empty, because it is not: an operator told "is empty"
// looks at a list with lines in it and decides the message is wrong.
func TestEveryUnusableJobSignerKeyIsSaidSoInTheRefusal(t *testing.T) {
	_, mangled := p384Line(t, "ops")
	n := nodeForEvidence(t, "require_job_signature: true\n"+yamlList("job_signer_keys", "typo", mangled))
	required, err := parseSignatureRequirement(n.cfg.Get("require_job_signature"))
	if err != nil {
		t.Fatal(err)
	}
	n.signatureRequired = required
	n.signerKeyList = n.signerKeys()
	n.refusals = make(chan *job.Return, 4)
	n.executor = newExecutor(n, 4, func(*job.Return) {})

	n.acceptJob(jobMessage(t, "20261207T080000000001"))
	if n.executor.Depth() != 0 {
		t.Fatal("a node whose every signer key was skipped accepted a job it must verify")
	}
	refusal := lastRefusal(t, n)
	if !strings.Contains(refusal, "none of the 2 lines") || strings.Contains(refusal, "is empty") {
		t.Errorf("the refusal does not say the lines were skipped: %s", refusal)
	}
}

// halostat_node_trust_keys_skipped says how many lines of each trusted-key
// setting were skipped, and is exported at 0 for all three from the start
// so that `> 0` is the whole alert. Each of the three paths that skip has
// to set it: a gauge that one of them forgets reads 0 for a node that is
// refusing everything that key signed.
func TestSkippedTrustKeysAreOnTheGauge(t *testing.T) {
	good, mangled := p384Line(t, "ops")
	clean := nodeForEvidence(t, "metrics_listen: 127.0.0.1:0\n")
	body := expositionOf(t, clean.metrics)
	for _, setting := range trustKeySettings {
		if want := fmt.Sprintf(`halostat_node_trust_keys_skipped{setting=%q} 0`, setting); !strings.Contains(body, want) {
			t.Errorf("a node that skipped nothing does not export %s:\n%s", want, body)
		}
	}

	n := nodeForEvidence(t, "metrics_listen: 127.0.0.1:0\nrequire_state_signature: warn\n"+
		yamlList("job_signer_keys", "typo", good)+
		yamlList("state_signer_keys", "typo", "typo not-base64!!", mangled)+
		yamlList("extension_trust_keys", "typo", "typo not-base64!!"))
	n.signerKeys()
	n.buildTreeGuard()
	n.extensionLoadOptions()
	body = expositionOf(t, n.metrics)
	for setting, want := range map[string]int{
		"job_signer_keys": 1, "state_signer_keys": 3, "extension_trust_keys": 2,
	} {
		if line := fmt.Sprintf(`halostat_node_trust_keys_skipped{setting=%q} %d`, setting, want); !strings.Contains(body, line) {
			t.Errorf("the gauge does not say %s:\n%s", line, body)
		}
	}
}
