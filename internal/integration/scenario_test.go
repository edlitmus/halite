// Package integration is step 1 of SPEC 31's Integration layer: one
// scripted scenario in which a hub, its API, three nodes and a real sshd
// run as separate processes over real mTLS on loopback, and every
// capability SPEC 31's Integration row names is driven once and its
// effect asserted.
//
// What it is not, yet, is the row. SPEC asks for a containerised hub and
// nodes "across every tier 1 platform"; this is one host, loopback, no
// containers and no Windows node, and it runs wherever `go test` does.
// The later steps of plan.md item 36 run this same scenario in images
// and across hosts, which is why nothing here reads the checkout but the
// build (and HALOSTAT_INTEGRATION_BIN skips even that), every port is
// one the kernel chose, and every path is under one temporary root.
//
// internal/specaudit holds the scenario to SPEC's row: each capability
// the row names has a step function here carrying an `integration:`
// marker on a line of its comment, the test refers to the step so that it
// runs, and it is not trivially small. A capability added to the row with no step fails
// there, and so does a step emptied down to its marker.
package integration

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"
)

// The scenario's nodes. n1 carries the beacon; n2 and n3 are the two
// ends of the orchestration.
var nodeIDs = []string{"n1", "n2", "n3"}

// coldStartTarget is SPEC 30's row "Cold start to first highstate":
// under 15 s including enrollment. Logged against, never asserted: a
// wall clock on a shared runner measures the runner (internal/perf's
// package comment), and one loopback host is not the row's method.
const coldStartTarget = 15 * time.Second

// TestTheFleetRunsEndToEndAsSeparateProcesses is the scenario. Each step
// is a subtest so that the log names what ran, and a step that fails
// stops the ones after it, which depend on what it left behind.
func TestTheFleetRunsEndToEndAsSeparateProcesses(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs a hub, an API, three nodes and an sshd")
	}
	if runtime.GOOS == "windows" {
		t.Skip("the hub is not supported on Windows (SPEC 27.1; node-only, reaffirmed 2026-12-31), " +
			"so there is no hub here to run the scenario against")
	}
	fleet := newLab(t, buildBinaries(t))
	fleet.writeTree()

	report := &scenarioReport{skipped: map[string]string{}}
	t.Cleanup(func() { t.Log(report.String()) })

	steps := []struct {
		name string
		run  func(*testing.T, *lab, *scenarioReport)
	}{
		{"enrollment", stepEnrollment},
		{"pillar-and-highstate", stepPillarAndHighstate},
		{"beacon-to-reactor", stepBeaconToReactor},
		{"orchestration", stepOrchestration},
		{"agentless", stepAgentless},
		{"api", stepAPI},
	}
	for i, step := range steps {
		ok := t.Run(step.name, func(t *testing.T) {
			fleet.t = t
			step.run(t, fleet, report)
		})
		fleet.t = t
		report.record(step.name, ok, report.skipped[step.name])
		if !ok {
			for _, rest := range steps[i+1:] {
				report.record(rest.name, false, "not run: an earlier step failed")
			}
			return
		}
	}
}

// writeTree writes every file the scenario needs before the hub starts:
// the hub's configuration, its policy, the state and pillar trees, the
// reaction, and each node's configuration. The policy is complete
// before the first start, so the hub is started once, and the cold
// start figure is one start rather than a start and a restart.
func (l *lab) writeTree() {
	t := l.t
	dir := l.dir
	l.write("hub/hub.yaml", fmt.Sprintf(`listen: %s
state_dir: %[2]s/hub/state
cache_dir: %[2]s/hub/cache
enrollment_mode: manual
policy: %[2]s/hub/policy.yaml
file_roots: {base: [%[2]s/hub/states]}
pillar_roots: {base: [%[2]s/hub/pillar]}
reactor:
  - tag: 'halostat/beacon/*/filechanges/**'
    sls:
      - %[2]s/hub/reactor/heal.sls
    principal: 'reactor:heal'
    debounce: 1s
ssh_options:
  - UserKnownHostsFile=%[2]s/ssh/known_hosts
  - GlobalKnownHostsFile=/dev/null
  - StrictHostKeyChecking=yes
  - IdentityAgent=none
`, l.hubAddr, dir))

	// Each principal gets what its step needs and nothing more, so a
	// step that passes is not passing on a grant it should not have.
	l.write("hub/policy.yaml", `roles:
  administrator:
    - target: '*'
      # No wildcard grants these: pillar.get reads a node's secrets,
      # and file.write is counted as running arbitrary code. The
      # beacon step uses it to change the managed file by hand.
      functions: ['*', 'pillar.get', 'file.write']
    - target: '*'
      runners: ['*']
  heal:
    - target: '*'
      functions: ['state.apply']
      args:
        'state.apply':
          allow_sls: ['motd']
          deny_kwargs: ['pillar']
  api-service:
    - target: '*'
      functions: ['test.ping', 'test.version']
    - target: '*'
      runners: ['jobs.list_jobs', 'jobs.list_job', 'event.listen', 'manage.up', 'manage.down', 'cache.grains']
    - act_for: ['local:*']
  api-user:
    - target: '*'
      functions: ['test.ping', 'test.version']
    - target: '*'
      runners: ['jobs.list_jobs', 'jobs.list_job', 'event.listen']
bindings:
  - principal: 'cert:CN=ed'
    roles: ['administrator']
  - principal: 'reactor:heal'
    roles: ['heal']
  - principal: 'cert:CN=api'
    roles: ['api-service']
  - principal: 'local:alice'
    roles: ['api-user']
`)

	// The pillar a highstate's result depends on: the file's contents
	// come from it and from nowhere else.
	l.write("hub/pillar/top.sls", "base:\n  '*':\n    - common\n")
	l.write("hub/pillar/common.sls", "motd: 'managed for {{ grains[\"id\"] }} by pillar'\n")

	l.write("hub/states/top.sls", "base:\n  '*':\n    - motd\n")
	l.write("hub/states/motd.sls", fmt.Sprintf(`motd:
  file.managed:
    - name: %s/out/{{ grains['id'] }}/motd
    - contents: {{ pillar['motd'] | yaml_dquote }}
    - makedirs: True
`, dir))
	l.write("hub/states/stamp.sls", fmt.Sprintf(`stamp:
  file.managed:
    - name: %s/out/{{ grains['id'] }}/stamp
    - contents: stamped
    - makedirs: True
`, dir))
	// Written second-step-first on purpose: the order the run takes is
	// the requisite's, and a run that followed the file would put n3
	// ahead of n2.
	l.write("hub/states/ordered.sls", `second:
  salt.state:
    - tgt: n3
    - sls: [stamp]
    - require:
      - salt: first

first:
  salt.state:
    - tgt: n2
    - sls: [stamp]
`)

	// The self-repairing file of handbook chapter 24: the beacon sees
	// the managed file change, and the reaction applies the one SLS that
	// owns it to the node that spoke.
	l.write("hub/reactor/heal.sls", `{% set node = data['id'] %}
heal_{{ node }}:
  local.state.apply:
    - tgt: {{ node }}
    - arg:
      - motd
`)

	l.writeNode("n1", fmt.Sprintf(`beacons:
  filechanges:
    - files:
        - %s/out/n1/motd
    - interval: 1
    - onchangeonly: True
    - disable_during_state_run: True
`, dir))
	l.writeNode("n2", "")
	l.writeNode("n3", "")
	t.Logf("the lab is under %s; the hub listens on %s", dir, l.hubAddr)
}

// stepEnrollment starts the hub, enrolls the three nodes, accepts them,
// and asks each one something.
//
// integration:enrollment
func stepEnrollment(t *testing.T, l *lab, _ *scenarioReport) {
	l.startHub()
	for _, name := range []string{"ed", "api"} {
		if out, err := l.hub("keys", "operator", "create", name); err != nil {
			t.Fatalf("keys operator create %s: %v\n%s", name, err, out)
		}
	}
	l.enroll(nodeIDs...)

	var answers map[string]any
	l.waitFor("every node to answer test.ping", 60*time.Second, func() bool {
		out, err := l.hub("run", "*", "test.ping", "--as", "ed", "--out", "json")
		answers = map[string]any{}
		return err == nil && json.Unmarshal([]byte(jsonPart(out)), &answers) == nil && len(answers) == len(nodeIDs)
	})
	for _, id := range nodeIDs {
		if answers[id] != true {
			t.Errorf("%s answered test.ping with %v, want true", id, answers[id])
		}
	}

	out, err := l.hub("run", "*", "test.version", "--as", "ed", "--out", "json")
	if err != nil {
		t.Fatalf("test.version: %v\n%s", err, out)
	}
	versions := map[string]any{}
	if err := json.Unmarshal([]byte(jsonPart(out)), &versions); err != nil {
		t.Fatalf("test.version printed something that is not JSON: %v\n%s", err, out)
	}
	for _, id := range nodeIDs {
		if v, _ := versions[id].(string); v == "" {
			t.Errorf("%s answered test.version with %v, want a version string", id, versions[id])
		}
	}

	out, err = l.hub("keys", "list", "--out", "json")
	if err != nil {
		t.Fatalf("keys list: %v\n%s", err, out)
	}
	for _, id := range nodeIDs {
		if !strings.Contains(out, `"`+id+`"`) {
			t.Errorf("keys list does not name %s as accepted:\n%s", id, out)
		}
	}
}

// stepPillarAndHighstate applies the highstate to every node and
// checks that what it wrote came from the pillar the hub compiled for
// that node. The first successful return is also the end of the cold
// start figure, which started when the hub process did.
//
// integration:highstate
// integration:pillar
func stepPillarAndHighstate(t *testing.T, l *lab, report *scenarioReport) {
	out, err := l.hub("run", "*", "state.apply", "--as", "ed", "--out", "json")
	coldStart := time.Since(l.hubStarted)
	if err != nil {
		t.Fatalf("the highstate failed: %v\n%s", err, out)
	}
	results := decodeStateReturns(t, out)
	for _, id := range nodeIDs {
		states, ok := results[id]
		if !ok {
			t.Fatalf("no highstate return from %s:\n%s", id, out)
		}
		wantAllSucceeded(t, id, states, "motd")
	}
	report.coldStart = coldStart
	t.Logf("cold start to first highstate: %s, from the hub process starting to the first highstate "+
		"returning from all %d nodes, enrollment of all of them included (SPEC 30's target: under %s). "+
		"One host, loopback, %s/%s: this is what it is and not the row's method.",
		coldStart.Round(time.Millisecond), len(nodeIDs), coldStartTarget, runtime.GOOS, runtime.GOARCH)

	// The contents are the pillar's, per node: read back through the
	// node rather than off this machine's disk, so the assertion holds
	// wherever the node runs.
	for _, id := range nodeIDs {
		want := "managed for " + id + " by pillar"
		if got := l.readOnNode(t, id, l.path("out/"+id+"/motd")); strings.TrimSpace(got) != want {
			t.Errorf("%s's motd holds %q after the highstate, want %q from its pillar", id, got, want)
		}
	}
	pillar, err := l.hub("run", "n2", "pillar.get", "motd", "--as", "ed", "--out", "json")
	if err != nil || !strings.Contains(pillar, "managed for n2 by pillar") {
		t.Errorf("pillar.get motd on n2 did not return the compiled pillar: %v\n%s", err, pillar)
	}
}

// stepBeaconToReactor changes the file the highstate manages on n1. The
// beacon on n1 sees it and puts an event on the bus; the reactor on the
// hub matches it and applies `motd` to n1, as `reactor:heal`, which the
// policy allows that one SLS and nothing else. The assertion is the
// repair, not the event: a reactor that matched and was refused, or
// dispatched nothing, leaves the file as it was changed.
//
// integration:beacons
// integration:reactors
func stepBeaconToReactor(t *testing.T, l *lab, _ *scenarioReport) {
	motd := l.path("out/n1/motd")
	want := "managed for n1 by pillar"
	// The beacon has to have read the file as the highstate left it,
	// or the change below is its first reading and onchangeonly says
	// nothing about it. Two of its one-second intervals.
	time.Sleep(2500 * time.Millisecond)
	if out, err := l.hub("run", "n1", "file.write", motd, "changed by hand", "--as", "ed", "--out", "json"); err != nil {
		t.Fatalf("changing the file: %v\n%s", err, out)
	}
	changedAt := time.Now()
	if got := l.readOnNode(t, "n1", motd); strings.TrimSpace(got) == want {
		t.Fatalf("the file was not changed; the step would pass without a reaction")
	}

	var got string
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		got = l.readOnNode(t, "n1", motd)
		if strings.TrimSpace(got) == want {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if strings.TrimSpace(got) != want {
		// The hub's lines about the beacon and the reactor, rather than
		// its tail, which by now is a minute of the file.read polling.
		var said []string
		for _, line := range strings.Split(l.hubLog.String(), "\n") {
			if strings.Contains(line, "react") || strings.Contains(line, "/beacon/") {
				said = append(said, line)
			}
		}
		t.Fatalf("the reactor did not put n1's motd back within 60s of it changing: it holds %q, want %q.\n"+
			"what the hub said about the beacon and the reactor:\n%s", got, want, tail(strings.Join(said, "\n"), 20))
	}
	t.Logf("the reaction repaired n1's motd %s after it was changed", time.Since(changedAt).Round(100*time.Millisecond))

	// And it was the reactor's job, under its own principal, that did.
	out, err := l.hub("jobs", "list", "--limit", "50", "--out", "json")
	if err != nil {
		t.Fatalf("jobs list: %v\n%s", err, out)
	}
	var jobs []struct {
		Fun       string `json:"fun"`
		Submitter string `json:"submitter"`
		Target    string `json:"target"`
	}
	if err := json.Unmarshal([]byte(jsonPart(out)), &jobs); err != nil {
		t.Fatalf("jobs list printed something that is not JSON: %v\n%s", err, out)
	}
	byReactor := false
	for _, j := range jobs {
		if j.Fun == "state.apply" && j.Submitter == "reactor:heal" {
			byReactor = true
		}
	}
	if !byReactor {
		t.Errorf("no state.apply job submitted by reactor:heal is in the job cache:\n%s", out)
	}
}

// stepOrchestration runs an orchestration of two steps on two nodes,
// the second requiring the first, written in the file the other way
// round. Both must have run, on the node each names, and in the
// requisite's order.
//
// integration:orchestration
func stepOrchestration(t *testing.T, l *lab, _ *scenarioReport) {
	out, err := l.hub("orch", "run", "ordered", "--as", "ed", "--out", "json")
	if err != nil {
		t.Fatalf("orch run ordered: %v\n%s", err, out)
	}
	var run struct {
		JID   string     `json:"jid"`
		State string     `json:"state"`
		Steps []orchStep `json:"steps"`
	}
	if err := json.Unmarshal([]byte(jsonPart(out)), &run); err != nil {
		t.Fatalf("orch run printed something that is not JSON: %v\n%s", err, out)
	}
	if run.State != "complete" {
		t.Errorf("the orchestration is %q, want complete:\n%s", run.State, out)
	}
	if len(run.Steps) != 2 {
		t.Fatalf("the orchestration has %d steps, want 2:\n%s", len(run.Steps), out)
	}
	sort.Slice(run.Steps, func(i, j int) bool { return run.Steps[i].Order < run.Steps[j].Order })
	first, second := run.Steps[0], run.Steps[1]
	if first.ID != "first" || second.ID != "second" {
		t.Fatalf("the steps ran as %s then %s, want first then second, as the requisite orders them:\n%s",
			first.ID, second.ID, out)
	}
	for _, s := range []struct {
		step orchStep
		node string
	}{{first, "n2"}, {second, "n3"}} {
		if s.step.Result == nil || !*s.step.Result {
			t.Errorf("step %s did not succeed:\n%s", s.step.ID, out)
		}
		if len(s.step.Nodes) != 1 || s.step.Nodes[0] != s.node {
			t.Errorf("step %s ran on %v, want only %s", s.step.ID, s.step.Nodes, s.node)
		}
		ret, ok := s.step.Returns[s.node]
		if !ok {
			t.Errorf("step %s has no return from %s:\n%s", s.step.ID, s.node, out)
			continue
		}
		states := map[string]stateResult{}
		if err := json.Unmarshal(ret, &states); err != nil {
			t.Errorf("step %s's return from %s is not a state return: %v\n%s", s.step.ID, s.node, err, ret)
			continue
		}
		wantAllSucceeded(t, s.node, states, "stamp")
	}
	// A JID is the hub's clock at dispatch, so the second job was sent
	// after the first; the run waits for a step's returns before it
	// starts the next, so this is "after the first finished".
	if first.JobJID == "" || second.JobJID == "" || !(first.JobJID < second.JobJID) {
		t.Errorf("the jobs were dispatched as %q then %q; want first's before second's", first.JobJID, second.JobJID)
	}
}

// stepAgentless runs `halostat-hub ssh` against a real sshd started for
// the test as this account, on a loopback port, with its own host key,
// authorized_keys and configuration, so that none of the account's own
// ssh state is read for trust. It checks a ping and a state run whose
// pillar the hub compiled from the roster's grains.
//
// integration:agentless
func stepAgentless(t *testing.T, l *lab, report *scenarioReport) {
	sshd, err := findSSHD()
	if err != nil {
		report.skipped["agentless"] = "did not run: " + err.Error()
		t.Skipf("agentless mode needs a real sshd and this machine has none (%v); THIS STEP DID NOT RUN", err)
	}
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		report.skipped["agentless"] = "did not run: no ssh-keygen"
		t.Skipf("no ssh-keygen to make the throwaway keys (%v); THIS STEP DID NOT RUN", err)
	}
	account, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	sshDir := l.path("ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"host_ed25519", "client_ed25519"} {
		if out, err := exec.Command(keygen, "-q", "-t", "ed25519", "-N", "", "-C", "integration",
			"-f", filepath.Join(sshDir, key)).CombinedOutput(); err != nil {
			t.Fatalf("ssh-keygen %s: %v\n%s", key, err, out)
		}
	}
	clientPub, err := os.ReadFile(filepath.Join(sshDir, "client_ed25519.pub"))
	if err != nil {
		t.Fatal(err)
	}
	hostPub, err := os.ReadFile(filepath.Join(sshDir, "host_ed25519.pub"))
	if err != nil {
		t.Fatal(err)
	}
	l.write("ssh/authorized_keys", string(clientPub))
	addr := freeAddr(t)
	port := addr[strings.LastIndex(addr, ":")+1:]
	l.write("ssh/known_hosts", fmt.Sprintf("[127.0.0.1]:%s %s", port, hostPub))
	// Not root, so no privilege separation and no PAM; StrictModes off
	// because a test's temporary directory is not the home directory
	// sshd's checks are written for. The sftp subsystem because scp
	// speaks SFTP since OpenSSH 9.0, and every packaged sshd_config
	// declares one: without it the binary's transfer is refused with
	// "subsystem not found" (seen on beastie's OpenSSH 10.6).
	l.write("ssh/sshd_config", fmt.Sprintf(`Port %s
ListenAddress 127.0.0.1
HostKey %[2]s/host_ed25519
PidFile %[2]s/sshd.pid
AuthorizedKeysFile %[2]s/authorized_keys
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
StrictModes no
AllowUsers %[3]s
Subsystem sftp internal-sftp
`, port, sshDir, account.Username))
	if out, err := exec.Command(sshd, "-t", "-f", filepath.Join(sshDir, "sshd_config")).CombinedOutput(); err != nil {
		t.Fatalf("%s refuses the throwaway configuration: %v\n%s", sshd, err, out)
	}
	l.start("sshd", sshd, "-D", "-e", "-f", filepath.Join(sshDir, "sshd_config"))
	l.waitFor("sshd to listen on "+addr, 30*time.Second, func() bool {
		c, err := net.DialTimeout("tcp", addr, time.Second)
		if err == nil {
			c.Close()
		}
		return err == nil
	})

	l.write("roster", fmt.Sprintf(`agentless1:
  host: 127.0.0.1
  port: %s
  user: %s
  priv: %s/client_ed25519
  identities_only: true
  thin_dir: %s
  grains:
    id: agentless1
    role: agentless
`, port, account.Username, sshDir, l.path("thin")))
	ssh := func(args ...string) string {
		t.Helper()
		out, err := l.hub(append([]string{"ssh"}, append(args,
			"--roster-file", l.path("roster"), "--thin", filepath.Join(l.bin, "halostat-node"))...)...)
		if err != nil {
			t.Fatalf("halostat-hub ssh %s: %v\n%s\nsshd:\n%s", strings.Join(args, " "), err, out,
				tail(l.logs["sshd"].String(), 20))
		}
		return out
	}

	if out := ssh("-G", "role:agentless", "test.ping", "--out", "json"); !strings.Contains(jsonPart(out), `"agentless1": true`) &&
		!strings.Contains(strings.ReplaceAll(jsonPart(out), " ", ""), `"agentless1":true`) {
		t.Fatalf("the agentless target did not answer test.ping:\n%s", out)
	}
	out := ssh("agentless1", "state.apply", "motd", "--out", "json")
	results := decodeStateReturns(t, out)
	states, ok := results["agentless1"]
	if !ok {
		t.Fatalf("no state return from agentless1:\n%s", out)
	}
	wantAllSucceeded(t, "agentless1", states, "motd")
	out = ssh("agentless1", "file.read", l.path("out/agentless1/motd"), "--out", "json")
	if !strings.Contains(out, "managed for agentless1 by pillar") {
		t.Errorf("the agentless target's motd does not hold the pillar the hub compiled from its roster grains:\n%s", out)
	}
}

// stepAPI starts halostat-api against the hub with a local account,
// logs in, opens the event stream, runs a function through the API, and
// reads the job back through the job endpoints. The stream must deliver
// the return of the job this step caused, not merely be open.
//
// integration:api
func stepAPI(t *testing.T, l *lab, _ *scenarioReport) {
	password := fmt.Sprintf("integration-%d", time.Now().UnixNano())
	hashCmd := exec.Command(filepath.Join(l.bin, "halostat-api"), "account", "hash")
	hashCmd.Stdin = strings.NewReader(password)
	hashOut, err := hashCmd.Output()
	if err != nil {
		t.Fatalf("halostat-api account hash: %v", err)
	}
	hash := strings.TrimSpace(string(hashOut))
	l.write("api/accounts.yaml", fmt.Sprintf("accounts:\n  alice:\n    hash: '%s'\n    roles: ['api-user']\n", hash))
	pool := servingCertificate(t, l.path("api/api.crt"), l.path("api/api.key"))
	apiAddr := freeAddr(t)
	l.write("api/api.yaml", fmt.Sprintf(`listen: %s
hub: %s
api_operator: api
pki_dir: %[3]s/hub/pki
state_dir: %[3]s/api/state
cache_dir: %[3]s/api/cache
policy: %[3]s/hub/policy.yaml
tls_cert: %[3]s/api/api.crt
tls_key: %[3]s/api/api.key
accounts: %[3]s/api/accounts.yaml
`, apiAddr, l.hubAddr, l.dir))
	l.start("api", filepath.Join(l.bin, "halostat-api"), "serve", "--config", l.path("api/api.yaml"), "--root", l.path("api"))

	base := "https://" + apiAddr
	client := &http.Client{
		Timeout:   2 * time.Minute,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13}},
	}
	l.waitFor("the API to be ready", 60*time.Second, func() bool {
		resp, err := client.Get(base + "/v1/readyz")
		if err != nil {
			return false
		}
		resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	})

	call := func(method, path, token string, body any, want int) []byte {
		t.Helper()
		var reader io.Reader
		if body != nil {
			b, err := json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			reader = bytes.NewReader(b)
		}
		req, err := http.NewRequest(method, base+path, reader)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		defer resp.Body.Close()
		got, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != want {
			t.Fatalf("%s %s answered %d, want %d: %s", method, path, resp.StatusCode, want, got)
		}
		return got
	}

	var login struct {
		Token     string `json:"token"`
		Principal string `json:"principal"`
	}
	if err := json.Unmarshal(call("POST", "/v1/login", "",
		map[string]string{"username": "alice", "password": password, "eauth": "local"}, http.StatusOK), &login); err != nil {
		t.Fatal(err)
	}
	if login.Token == "" || login.Principal != "local:alice" {
		t.Fatalf("the login answered token %q principal %q", login.Token, login.Principal)
	}
	// After the good login, because a failure starts the login backoff
	// and a good login straight after it is answered 429.
	call("POST", "/v1/login", "", map[string]string{"username": "alice", "password": "wrong", "eauth": "local"},
		http.StatusUnauthorized)

	// The stream is opened before the job, from=latest, so what it
	// delivers was caused by this step.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	events := openEventStream(t, ctx, client, base+"/v1/events?tag=halostat/job/**&from=latest", login.Token)

	var ran struct {
		JID    string         `json:"jid"`
		Return map[string]any `json:"return"`
	}
	if err := json.Unmarshal(call("POST", "/v1/run", login.Token,
		map[string]any{"client": "local", "tgt": "n1", "fun": "test.ping"}, http.StatusOK), &ran); err != nil {
		t.Fatal(err)
	}
	if ran.JID == "" || ran.Return["n1"] != true {
		t.Fatalf("POST /v1/run of test.ping on n1 answered jid %q return %v", ran.JID, ran.Return)
	}
	// A function the role does not hold is refused at the API.
	call("POST", "/v1/run", login.Token, map[string]any{"client": "local", "tgt": "n1", "fun": "state.apply"},
		http.StatusForbidden)

	// The jobs.list_jobs runner's answer, forwarded as it is.
	if listed := call("GET", "/v1/jobs?limit=50", login.Token, nil, http.StatusOK); !json.Valid(listed) ||
		!bytes.Contains(listed, []byte(`"`+ran.JID+`"`)) {
		t.Errorf("GET /v1/jobs does not list %s: %s", ran.JID, listed)
	}
	var detail struct {
		JID        string         `json:"jid"`
		State      string         `json:"state"`
		OnBehalfOf string         `json:"on_behalf_of"`
		Returns    map[string]any `json:"returns"`
	}
	if err := json.Unmarshal(call("GET", "/v1/jobs/"+ran.JID, login.Token, nil, http.StatusOK), &detail); err != nil {
		t.Fatal(err)
	}
	if detail.State != "complete" || detail.Returns["n1"] != true || detail.OnBehalfOf != "local:alice" {
		t.Errorf("GET /v1/jobs/%s answered state %q returns %v on behalf of %q; want complete, n1 true, local:alice",
			ran.JID, detail.State, detail.Returns, detail.OnBehalfOf)
	}

	want := "halostat/job/" + ran.JID + "/ret/n1"
	timeout := time.After(30 * time.Second)
	for {
		select {
		case tag, ok := <-events:
			if !ok {
				t.Fatalf("the event stream ended before it delivered %s", want)
			}
			if tag == want {
				return
			}
		case <-timeout:
			t.Fatalf("the event stream did not deliver %s within 30s", want)
		}
	}
}

// openEventStream reads an SSE stream and sends each record's event
// name, which is the bus tag, until ctx is cancelled.
func openEventStream(t *testing.T, ctx context.Context, client *http.Client, url, token string) <-chan string {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "text/event-stream")
	streaming := *client
	streaming.Timeout = 0
	resp, err := streaming.Do(req)
	if err != nil {
		t.Fatalf("opening the event stream: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		t.Fatalf("GET /v1/events answered %d: %s", resp.StatusCode, body)
	}
	tags := make(chan string, 64)
	go func() {
		defer close(tags)
		defer resp.Body.Close()
		scanner := bufio.NewScanner(resp.Body)
		scanner.Buffer(make([]byte, 64<<10), 4<<20)
		for scanner.Scan() {
			if tag, ok := strings.CutPrefix(scanner.Text(), "event: "); ok {
				select {
				case tags <- tag:
				case <-ctx.Done():
					return
				}
			}
		}
	}()
	return tags
}

// readOnNode reads a file through the node, so the check holds wherever
// the node runs.
func (l *lab) readOnNode(t *testing.T, id, path string) string {
	t.Helper()
	out, err := l.hub("run", id, "file.read", path, "--as", "ed", "--out", "json")
	if err != nil {
		t.Fatalf("file.read %s on %s: %v\n%s", path, id, err, out)
	}
	got := map[string]any{}
	if err := json.Unmarshal([]byte(jsonPart(out)), &got); err != nil {
		t.Fatalf("file.read printed something that is not JSON: %v\n%s", err, out)
	}
	s, _ := got[id].(string)
	return s
}

// orchStep is the part of one orchestration step these checks read.
type orchStep struct {
	ID      string                     `json:"id"`
	Order   int                        `json:"order"`
	Result  *bool                      `json:"result"`
	JobJID  string                     `json:"job_jid"`
	Nodes   []string                   `json:"nodes"`
	Returns map[string]json.RawMessage `json:"returns"`
}

// stateResult is the part of one state's return these steps read.
type stateResult struct {
	Result  *bool  `json:"result"`
	Comment string `json:"comment"`
	ID      string `json:"__id__"`
}

// decodeStateReturns reads `--out json` of a state run: node to state
// key to result.
func decodeStateReturns(t *testing.T, out string) map[string]map[string]stateResult {
	t.Helper()
	results := map[string]map[string]stateResult{}
	if err := json.Unmarshal([]byte(jsonPart(out)), &results); err != nil {
		t.Fatalf("the state run printed something that is not a state return: %v\n%s", err, out)
	}
	return results
}

// wantAllSucceeded fails unless the return holds a state with the given
// ID and every state in it succeeded.
func wantAllSucceeded(t *testing.T, node string, states map[string]stateResult, id string) {
	t.Helper()
	if len(states) == 0 {
		t.Errorf("%s returned no states", node)
	}
	seen := false
	for key, s := range states {
		if s.Result == nil || !*s.Result {
			t.Errorf("%s: %s did not succeed: %s", node, key, s.Comment)
		}
		seen = seen || s.ID == id || strings.Contains(key, "-"+id+"_|")
	}
	if !seen {
		t.Errorf("%s's return has no state %s: %v", node, id, states)
	}
}

// jsonPart is the JSON a command printed, without whatever it wrote to
// stderr before it.
func jsonPart(out string) string {
	if i := strings.IndexAny(out, "{["); i >= 0 {
		return out[i:]
	}
	return out
}

// scenarioReport is what the test says at the end, so that a reader of
// a green log can see which steps ran and which did not.
type scenarioReport struct {
	lines     []string
	skipped   map[string]string
	coldStart time.Duration
}

func (r *scenarioReport) record(step string, ok bool, why string) {
	if r.skipped == nil {
		r.skipped = map[string]string{}
	}
	switch {
	case why != "":
		r.lines = append(r.lines, fmt.Sprintf("  %-22s %s", step, why))
	case ok:
		r.lines = append(r.lines, fmt.Sprintf("  %-22s ran and passed", step))
	default:
		r.lines = append(r.lines, fmt.Sprintf("  %-22s FAILED", step))
	}
}

func (r *scenarioReport) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "integration scenario on %s/%s:\n%s\n", runtime.GOOS, runtime.GOARCH, strings.Join(r.lines, "\n"))
	if r.coldStart > 0 {
		fmt.Fprintf(&b, "  cold start to first highstate: %s (SPEC 30: under %s including enrollment; one host, loopback)\n",
			r.coldStart.Round(time.Millisecond), coldStartTarget)
	} else {
		b.WriteString("  cold start to first highstate: not measured\n")
	}
	return b.String()
}
