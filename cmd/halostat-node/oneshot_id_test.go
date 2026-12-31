package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// An agentless target's `id` grain is the node ID the hub sent, which is
// the roster name the hub compiled its pillar for. It was the target's
// own: runOneshot set the node ID from the request after the grains had
// been collected under the ID the target resolved for itself (its
// hostname, on a machine with no configuration), and the roster's grains
// were merged *under* the target's, so a roster's `id` lost too. The
// hub's pillar said one name and the state said another: a state writing
// to a path built from `grains['id']` with contents from a pillar built
// from the same grain wrote the roster name's contents to the hostname's
// path. Found by the integration scenario of plan.md item 36, on beastie,
// where the file landed under `beastie.edlitmus.info` rather than
// `agentless1`. DIVERGENCE 5.1009.
//
// An enrolled node's `id` grain is its node ID (internal/grains), so this
// is the agentless path agreeing with the enrolled one.
func TestAnAgentlessTargetsIDGrainIsTheNodeIDTheHubSent(t *testing.T) {
	out := filepath.Join(t.TempDir(), "out")
	pillar, err := json.Marshal(map[string]string{"owner": "pillar for agentless1"})
	if err != nil {
		t.Fatal(err)
	}
	code, written, _ := runOneshotFor(t, OneshotRequest{
		Protocol: OneshotProtocol,
		JID:      "20261231000000000001",
		NodeID:   "agentless1",
		Fun:      "state.apply",
		Arg:      []string{"who"},
		Pillar:   pillar,
		Grains:   json.RawMessage(`{"id": "agentless1", "role": "edge"}`),
		Files: map[string]string{
			"who.sls": "who:\n  file.managed:\n    - name: " + filepath.ToSlash(out) +
				"/{{ grains['id'] }}\n    - contents: \"{{ pillar['owner'] }} {{ grains['role'] }}\"\n    - makedirs: True\n",
		},
	})
	if code != 0 {
		t.Fatalf("the run exited %d; output:\n%s", code, written)
	}
	// runOneshotFor gives the target the ID oneshot-test of its own.
	if _, err := os.Stat(filepath.Join(out, "oneshot-test")); err == nil {
		t.Fatalf("the state rendered grains['id'] as the target's own ID, oneshot-test, not the node ID " +
			"agentless1 the hub sent and compiled the pillar for")
	}
	got, err := os.ReadFile(filepath.Join(out, "agentless1"))
	if err != nil {
		t.Fatalf("the state did not write the file named by grains['id'] = agentless1: %v\noutput:\n%s", err, written)
	}
	// The roster's other grains still reach the target.
	if string(got) != "pillar for agentless1 edge\n" {
		t.Errorf("the file holds %q, want the pillar's value and the roster's role grain", got)
	}
}
