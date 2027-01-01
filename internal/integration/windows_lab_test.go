package integration

import (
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
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// The Windows rows of SPEC 31's integration matrix (plan.md item 36, step
// 4): the hub and the API on this host, and the nodes on other hosts of a
// lab, over a real network. contrib/tofu/windows-lab raises the lab and
// runs this, as root, on its hub host; nowhere else has the nodes, so it
// skips everywhere else and says so.
//
// It reuses the loopback scenario's helpers and not its steps. Those read
// and write the nodes' files on this machine's disk, and here every node
// is somewhere else: a node's files are read through the node, as
// halostat sees them, and again through the lab's own mailbox, which is
// not halostat, so that a passing step does not rest on the thing it
// tests.
//
// The environment it reads, all written by contrib/tofu/windows-lab/lab.sh:
//
//	HALOSTAT_INTEGRATION_BIN     the hub, API and node built for this host
//	HALOSTAT_WINDOWS_LAB_MAILBOX the lab bucket's URL, as the hosts reach it
//	HALOSTAT_WINDOWS_LAB_HUB_IP  this host's address in the lab
//	HALOSTAT_WINDOWS_LAB_NODES   name=platform,... for every node
//	HALOSTAT_WINDOWS_LAB_BREAK   optional: "reactor" refuses the reaction
const (
	winLabMailboxEnv = "HALOSTAT_WINDOWS_LAB_MAILBOX"
	winLabHubIPEnv   = "HALOSTAT_WINDOWS_LAB_HUB_IP"
	winLabNodesEnv   = "HALOSTAT_WINDOWS_LAB_NODES"
	winLabBreakEnv   = "HALOSTAT_WINDOWS_LAB_BREAK"
	winLabHubPort    = "4510"
)

// labNode is one node of the lab and where the scenario keeps its files.
type labNode struct {
	id       string
	platform string // "windows" or "linux"
}

func (n labNode) windows() bool { return n.platform == "windows" }

func (n labNode) path(file string) string {
	if n.windows() {
		return `C:\halostat-lab\` + strings.ReplaceAll(file, "/", `\`)
	}
	return "/opt/halostat-lab/" + file
}

// winLabRun is what one run learned, printed at the end whether or not
// it passed, so that the table in the ledger is copied from a log.
type winLabRun struct {
	mu    sync.Mutex
	lines []string
}

func (r *winLabRun) logf(format string, args ...any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.lines = append(r.lines, fmt.Sprintf(format, args...))
}

func TestWindowsNodesJoinAHubOnAnotherHost(t *testing.T) {
	mailboxURL, hubIP, nodeSpec := os.Getenv(winLabMailboxEnv), os.Getenv(winLabHubIPEnv), os.Getenv(winLabNodesEnv)
	if mailboxURL == "" || hubIP == "" || nodeSpec == "" {
		t.Skipf("needs the Windows lab of contrib/tofu/windows-lab, which sets %s, %s and %s on its hub host; "+
			"THIS TEST DID NOT RUN", winLabMailboxEnv, winLabHubIPEnv, winLabNodesEnv)
	}
	var nodes []labNode
	for _, entry := range strings.Split(nodeSpec, ",") {
		id, platform, ok := strings.Cut(strings.TrimSpace(entry), "=")
		if !ok || (platform != "windows" && platform != "linux") {
			t.Fatalf("%s entry %q is not name=windows or name=linux", winLabNodesEnv, entry)
		}
		nodes = append(nodes, labNode{id: id, platform: platform})
	}
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].id < nodes[j].id })
	var windows []labNode
	var linux *labNode
	for i, n := range nodes {
		if n.windows() {
			windows = append(windows, n)
		} else if linux == nil {
			linux = &nodes[i]
		}
	}
	if len(windows) == 0 || linux == nil {
		t.Fatalf("%s is %q; the scenario needs at least one Windows node and one Linux node", winLabNodesEnv, nodeSpec)
	}

	box := &mailbox{base: strings.TrimRight(mailboxURL, "/"), client: &http.Client{Timeout: 30 * time.Second}, seq: map[string]int{}}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	hubAddr := net.JoinHostPort(hubIP, winLabHubPort)
	l := &lab{
		t: t, root: t, dir: dir, bin: buildBinaries(t),
		hubAddr: hubAddr,
		hubArgs: []string{"--config", dir + "/hub/hub.yaml", "--root", dir + "/hub", "--pki-dir", dir + "/hub/pki"},
		hubLog:  &syncBuffer{},
		logs:    map[string]*syncBuffer{},
	}
	l.logs["hub"] = l.hubLog
	t.Cleanup(func() {
		if t.Failed() {
			for name, log := range l.logs {
				t.Logf("---- the last of %s's log ----\n%s", name, tail(log.String(), 40))
			}
		}
	})
	run := &winLabRun{}
	t.Cleanup(func() {
		t.Logf("windows lab run, hub %s:\n  %s", hubAddr, strings.Join(run.lines, "\n  "))
	})
	writeWinLabTree(t, l, box, nodes, os.Getenv(winLabBreakEnv))

	for _, n := range nodes {
		out := box.mustRun(t, n, prepareScript(n, box.base), 10*time.Minute)
		run.logf("%s prepared: %s", n.id, strings.TrimSpace(lastLine(out)))
	}

	steps := []struct {
		name string
		fn   func(*testing.T)
	}{
		{"enrollment-and-cold-start", func(t *testing.T) { winLabEnroll(t, l, box, nodes, run) }},
		{"pillar-and-highstate", func(t *testing.T) { winLabHighstate(t, l, box, nodes, run) }},
		{"beacon-to-reactor", func(t *testing.T) { winLabBeacon(t, l, box, windows, run) }},
		{"orchestration", func(t *testing.T) { winLabOrchestrate(t, l, box, windows, *linux, run) }},
		{"api", func(t *testing.T) { winLabAPI(t, l, windows, run) }},
	}
	for i, step := range steps {
		ok := t.Run(step.name, func(t *testing.T) {
			l.t = t
			step.fn(t)
		})
		l.t = t
		if ok {
			run.logf("step %-26s ran and passed", step.name)
			continue
		}
		run.logf("step %-26s FAILED", step.name)
		for _, rest := range steps[i+1:] {
			run.logf("step %-26s not run: an earlier step failed", rest.name)
		}
		return
	}
}

// writeWinLabTree writes the hub's tree here and each node's
// configuration into the mailbox, from which the node fetches it. The
// states choose their paths by the node's kernel grain, so one tree
// serves both platforms, as an estate's does.
func writeWinLabTree(t *testing.T, l *lab, box *mailbox, nodes []labNode, breakWhat string) {
	dir := l.dir
	l.write("hub/hub.yaml", fmt.Sprintf(`listen: %s
state_dir: %[2]s/hub/state
cache_dir: %[2]s/hub/cache
enrollment_mode: manual
policy: %[2]s/hub/policy.yaml
file_roots: {base: [%[2]s/hub/states]}
pillar_roots: {base: [%[2]s/hub/pillar]}
reactor:
  - tag: 'halostat/beacon/*/watchdirs/**'
    sls:
      - %[2]s/hub/reactor/react.sls
    principal: 'reactor:react'
    debounce: 1s
`, l.hubAddr, dir))

	allowed := "reacted"
	if breakWhat == "reactor" {
		// The break of contrib/tofu/windows-lab/README.md: the reaction
		// is matched and refused, so the beacon step has to fail.
		allowed = "other"
	} else if breakWhat != "" {
		t.Fatalf("%s is %q; the only break is \"reactor\"", winLabBreakEnv, breakWhat)
	}
	l.write("hub/policy.yaml", fmt.Sprintf(`roles:
  administrator:
    - target: '*'
      functions: ['*', 'pillar.get', 'file.write']
    - target: '*'
      runners: ['*']
  react:
    - target: '*'
      functions: ['state.apply']
      args:
        'state.apply':
          allow_sls: ['%s']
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
      runners: ['jobs.list_jobs', 'jobs.list_job']
bindings:
  - principal: 'cert:CN=ed'
    roles: ['administrator']
  - principal: 'reactor:react'
    roles: ['react']
  - principal: 'cert:CN=api'
    roles: ['api-service']
  - principal: 'local:alice'
    roles: ['api-user']
`, allowed))

	l.write("hub/pillar/top.sls", "base:\n  '*':\n    - common\n")
	l.write("hub/pillar/common.sls", "motd: 'managed for {{ grains[\"id\"] }} by pillar'\n")
	l.write("hub/states/top.sls", "base:\n  '*':\n    - motd\n")
	// A Windows path in a single-quoted scalar, as an estate writes it:
	// YAML keeps every backslash.
	for _, sls := range []struct{ name, file, contents string }{
		{"motd", "motd", "{{ pillar['motd'] | yaml_dquote }}"},
		{"stamp", "stamp", "stamped"},
		{"reacted", "reacted", "'reacted on {{ grains[\"id\"] }}'"},
	} {
		l.write("hub/states/"+sls.name+".sls", fmt.Sprintf(`%[1]s:
  file.managed:
{%% if grains['kernel'] == 'Windows' %%}
    - name: 'C:\halostat-lab\out\%[2]s.txt'
{%% else %%}
    - name: /opt/halostat-lab/out/%[2]s
{%% endif %%}
    - contents: %[3]s
    - makedirs: True
`, sls.name, sls.file, sls.contents))
	}
	l.write("hub/reactor/react.sls", `{% set node = data['id'] %}
react_{{ node }}:
  local.state.apply:
    - tgt: {{ node }}
    - arg:
      - reacted
`)

	for _, n := range nodes {
		var cfg string
		if n.windows() {
			cfg = fmt.Sprintf(`hub: '%s'
node_id: %s
pki_dir: 'C:\halostat-lab\node\pki'
state_dir: 'C:\halostat-lab\node\state'
cache_dir: 'C:\halostat-lab\node\cache'
file_roots: {base: ['C:\halostat-lab\node\local']}
pillar_roots: {base: ['C:\halostat-lab\node\localp']}
beacons:
  watchdirs:
    - directories:
        'C:\halostat-lab\watch':
          mask: [create, modify]
    - interval: 1
`, l.hubAddr, n.id)
		} else {
			cfg = fmt.Sprintf(`hub: '%s'
node_id: %s
pki_dir: /opt/halostat-lab/node/pki
state_dir: /opt/halostat-lab/node/state
cache_dir: /opt/halostat-lab/node/cache
file_roots: {base: [/opt/halostat-lab/node/local]}
pillar_roots: {base: [/opt/halostat-lab/node/localp]}
`, l.hubAddr, n.id)
		}
		box.put(t, "cfg/"+n.id+"/node.yaml", []byte(cfg))
	}
	t.Logf("the hub's tree is under %s; the hub will listen on %s", dir, l.hubAddr)
}

// prepareScript puts a node back to nothing and stages its binary and
// configuration, before the hub starts, so that the cold start figure
// does not include copying 30 MB out of S3.
func prepareScript(n labNode, base string) string {
	if n.windows() {
		return fmt.Sprintf(`$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
try { Stop-ScheduledTask -TaskName halostat-lab-node -ErrorAction Stop } catch {}
try { Unregister-ScheduledTask -TaskName halostat-lab-node -Confirm:$false -ErrorAction Stop } catch {}
# A lab host runs no halostat but this lab's, so what is left is an earlier run's.
Get-Process halostat-node -ErrorAction SilentlyContinue | Stop-Process -Force
Start-Sleep -Seconds 1
foreach ($d in 'node','out','watch') { Remove-Item -Recurse -Force "C:\halostat-lab\$d" -ErrorAction SilentlyContinue }
foreach ($d in 'node\local','node\localp','watch','bin') { New-Item -ItemType Directory -Force "C:\halostat-lab\$d" | Out-Null }
Invoke-WebRequest -UseBasicParsing -Uri '%[1]s/bin/halostat-node.exe' -OutFile C:\halostat-lab\bin\halostat-node.exe
Invoke-WebRequest -UseBasicParsing -Uri '%[1]s/cfg/%[2]s/node.yaml' -OutFile C:\halostat-lab\node\node.yaml
$os = Get-CimInstance Win32_OperatingSystem
$v = & C:\halostat-lab\bin\halostat-node.exe version
Write-Output "$($os.Caption) $($os.Version), $v"
`, base, n.id)
	}
	return fmt.Sprintf(`set -e
systemctl stop halostat-lab-node 2>/dev/null || true
systemctl reset-failed halostat-lab-node 2>/dev/null || true
rm -rf /opt/halostat-lab/node /opt/halostat-lab/out
mkdir -p /opt/halostat-lab/node/local /opt/halostat-lab/node/localp /opt/halostat-lab/bin
curl -sf -o /opt/halostat-lab/bin/halostat-node '%[1]s/bin/halostat-node'
chmod 755 /opt/halostat-lab/bin/halostat-node
curl -sf -o /opt/halostat-lab/node/node.yaml '%[1]s/cfg/%[2]s/node.yaml'
. /etc/os-release
echo "$PRETTY_NAME $(uname -r), $(/opt/halostat-lab/bin/halostat-node version)"
`, base, n.id)
}

// startScript enrolls the node against the fingerprint and then runs it,
// in the background. There is no Windows service for the node (SPEC
// 27.1's node has no SCM wrapper yet), so on Windows it is a scheduled
// task running as SYSTEM, which is what an operator has without one.
func startScript(n labNode, fingerprint string) string {
	if n.windows() {
		return fmt.Sprintf(`$ErrorActionPreference = 'Stop'
$node = 'C:\halostat-lab\bin\halostat-node.exe'
$nodeArgs = '--config C:\halostat-lab\node\node.yaml --root C:\halostat-lab\node'
$cmd = "@echo off`+"`r`n"+`$node enroll --wait --hub-fingerprint %[1]s $nodeArgs > C:\halostat-lab\node\enroll.log 2>&1`+"`r`n"+`if errorlevel 1 exit /b 1`+"`r`n"+`$node connect $nodeArgs > C:\halostat-lab\node\connect.log 2>&1`+"`r`n"+`"
[IO.File]::WriteAllText('C:\halostat-lab\node\run.cmd', $cmd)
$action = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument '/c C:\halostat-lab\node\run.cmd'
$settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Register-ScheduledTask -TaskName halostat-lab-node -Action $action -Settings $settings -User SYSTEM -RunLevel Highest -Force | Out-Null
Start-ScheduledTask -TaskName halostat-lab-node
Write-Output "started at $((Get-Date).ToUniversalTime().ToString('o'))"
`, fingerprint)
	}
	return fmt.Sprintf(`set -e
cat > /opt/halostat-lab/node/run.sh <<'EOF'
n=/opt/halostat-lab/bin/halostat-node
a='--config /opt/halostat-lab/node/node.yaml --root /opt/halostat-lab/node'
$n enroll --wait --hub-fingerprint %s $a > /opt/halostat-lab/node/enroll.log 2>&1 || exit 1
exec $n connect $a > /opt/halostat-lab/node/connect.log 2>&1
EOF
systemd-run --unit halostat-lab-node sh /opt/halostat-lab/node/run.sh
echo "started at $(date -u +%%Y-%%m-%%dT%%H:%%M:%%SZ)"
`, fingerprint)
}

// readScript prints a file on the node, or fails if it is not there.
func readScript(n labNode, path string) string {
	if n.windows() {
		return fmt.Sprintf("$ErrorActionPreference = 'Stop'\n[IO.File]::ReadAllText('%s')\n", path)
	}
	return "cat '" + path + "'\n"
}

// winLabEnroll starts the hub, tells every node its fingerprint at once,
// accepts each request as it arrives, and runs each node's first
// highstate as soon as that node answers. The cold start figure is the
// hub process starting to that highstate's return, per node, and it
// includes the mailbox's delivery of the start command, which stands in
// for an operator running enroll.
func winLabEnroll(t *testing.T, l *lab, box *mailbox, nodes []labNode, run *winLabRun) {
	l.hubStarted = time.Now()
	l.start("hub", filepath.Join(l.bin, "halostat-hub"), append([]string{"serve", "--names", strings.Split(l.hubAddr, ":")[0]}, l.hubArgs...)...)
	l.waitFor("the hub's fingerprint", 60*time.Second, func() bool {
		out, err := l.hub("keys", "fingerprint")
		if fields := strings.Fields(out); err == nil && len(fields) > 0 {
			l.fingerprint = fields[len(fields)-1]
		}
		return l.fingerprint != ""
	})
	for _, name := range []string{"ed", "api"} {
		if out, err := l.hub("keys", "operator", "create", name); err != nil {
			t.Fatalf("keys operator create %s: %v\n%s", name, err, out)
		}
	}
	since := func() time.Duration { return time.Since(l.hubStarted).Round(time.Millisecond) }
	run.logf("hub up with fingerprint %s at +%s", l.fingerprint, since())

	var wg sync.WaitGroup
	for _, n := range nodes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			exit, out, err := box.try(n, startScript(n, l.fingerprint), 5*time.Minute)
			if err != nil || exit != 0 {
				t.Errorf("starting %s: exit %d, %v\n%s", n.id, exit, err, out)
				return
			}
			run.logf("%s: start command returned at +%s: %s", n.id, since(), strings.TrimSpace(lastLine(out)))
		}()
	}

	accepted := map[string]time.Duration{}
	deadline := time.Now().Add(5 * time.Minute)
	for len(accepted) < len(nodes) && time.Now().Before(deadline) {
		for _, n := range nodes {
			if _, done := accepted[n.id]; done {
				continue
			}
			if _, err := l.hub("keys", "accept", n.id); err == nil {
				accepted[n.id] = since()
				run.logf("%s: request accepted at +%s", n.id, accepted[n.id])
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	wg.Wait()
	if len(accepted) < len(nodes) {
		for _, n := range nodes {
			if _, done := accepted[n.id]; !done {
				_, log := box.run(t, n, readScript(n, n.path("node/enroll.log")), 2*time.Minute)
				t.Errorf("%s's enrollment request was never accepted; its enroll log:\n%s", n.id, log)
			}
		}
		t.FailNow()
	}

	type first struct {
		at  time.Duration
		out string
		err error
	}
	firsts := make(map[string]first, len(nodes))
	var mu sync.Mutex
	for _, n := range nodes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			pingDeadline := time.Now().Add(3 * time.Minute)
			for time.Now().Before(pingDeadline) {
				out, err := l.hub("run", n.id, "test.ping", "--as", "ed", "--out", "json", "--timeout", "10s")
				got := map[string]any{}
				if err == nil && json.Unmarshal([]byte(jsonPart(out)), &got) == nil && got[n.id] == true {
					break
				}
				time.Sleep(200 * time.Millisecond)
			}
			answered := since()
			out, err := l.hub("run", n.id, "state.apply", "--as", "ed", "--out", "json")
			at := since()
			mu.Lock()
			firsts[n.id] = first{at: at, out: out, err: err}
			mu.Unlock()
			run.logf("%s: answered test.ping at +%s; first highstate returned at +%s (cold start, SPEC 30: under %s)",
				n.id, answered, at, coldStartTarget)
		}()
	}
	wg.Wait()
	for _, n := range nodes {
		f := firsts[n.id]
		if f.err != nil {
			t.Errorf("%s's first highstate failed: %v\n%s", n.id, f.err, f.out)
			continue
		}
		results := decodeStateReturns(t, f.out)
		states, ok := results[n.id]
		if !ok {
			t.Errorf("no highstate return from %s:\n%s", n.id, f.out)
			continue
		}
		wantAllSucceeded(t, n.id, states, "motd")
	}

	out, err := l.hub("run", "*", "test.version", "--as", "ed", "--out", "json")
	if err != nil {
		t.Fatalf("test.version: %v\n%s", err, out)
	}
	versions := map[string]any{}
	if err := json.Unmarshal([]byte(jsonPart(out)), &versions); err != nil {
		t.Fatalf("test.version printed something that is not JSON: %v\n%s", err, out)
	}
	for _, n := range nodes {
		v, _ := versions[n.id].(string)
		if v == "" {
			t.Errorf("%s answered test.version with %v", n.id, versions[n.id])
		}
		run.logf("%s: test.version %s", n.id, v)
	}
	grains, err := l.hub("run", "*", "grains.item", "osfullname", "osrelease", "kernel", "--as", "ed", "--out", "json")
	if err == nil {
		run.logf("grains: %s", strings.Join(strings.Fields(jsonPart(grains)), " "))
	}
}

// winLabHighstate checks that the first highstate wrote the pillar's
// value under the platform's path: read through the node by halostat,
// and read again through the mailbox, which is not halostat.
func winLabHighstate(t *testing.T, l *lab, box *mailbox, nodes []labNode, run *winLabRun) {
	for _, n := range nodes {
		want := "managed for " + n.id + " by pillar"
		path := n.path("out/motd")
		if n.windows() {
			path += ".txt"
		}
		if got := l.readOnNode(t, n.id, path); strings.TrimSpace(got) != want {
			t.Errorf("file.read of %s on %s gives %q, want %q from its pillar", path, n.id, got, want)
		}
		exit, got := box.run(t, n, readScript(n, path), 2*time.Minute)
		if exit != 0 || strings.TrimSpace(got) != want {
			t.Errorf("%s holds %q on %s itself (exit %d), want %q", path, got, n.id, exit, want)
		} else {
			run.logf("%s: %s holds the pillar's value, read by halostat and by the lab's agent", n.id, path)
		}
	}
	w := nodes[0]
	for _, n := range nodes {
		if n.windows() {
			w = n
			break
		}
	}
	pillar, err := l.hub("run", w.id, "pillar.get", "motd", "--as", "ed", "--out", "json")
	if err != nil || !strings.Contains(pillar, "managed for "+w.id+" by pillar") {
		t.Errorf("pillar.get motd on %s did not return the compiled pillar: %v\n%s", w.id, err, pillar)
	}
}

// winLabBeacon creates a file in the directory each Windows node's
// watchdirs beacon watches. The beacon's event reaches the hub, whose
// reactor applies `reacted` to that node as reactor:react, and the
// assertion is the file that state writes, read on the node.
func winLabBeacon(t *testing.T, l *lab, box *mailbox, windows []labNode, run *winLabRun) {
	for _, n := range windows {
		reacted := n.path(`out\reacted.txt`)
		want := "reacted on " + n.id
		if exit, _ := box.run(t, n, readScript(n, reacted), 2*time.Minute); exit == 0 {
			t.Fatalf("%s exists on %s before the beacon fired, so the step would pass without a reaction", reacted, n.id)
		}
		trigger := n.path(fmt.Sprintf(`watch\trigger-%d.txt`, time.Now().UnixNano()))
		if out, err := l.hub("run", n.id, "file.write", trigger, "created by the windows lab", "--as", "ed", "--out", "json"); err != nil {
			t.Fatalf("writing %s on %s: %v\n%s", trigger, n.id, err, out)
		}
		changed := time.Now()
		var got string
		for time.Since(changed) < 90*time.Second {
			out, err := l.hub("run", n.id, "file.read", reacted, "--as", "ed", "--out", "json")
			m := map[string]any{}
			if err == nil && json.Unmarshal([]byte(jsonPart(out)), &m) == nil {
				got, _ = m[n.id].(string)
				if strings.TrimSpace(got) == want {
					break
				}
			}
			time.Sleep(500 * time.Millisecond)
		}
		if strings.TrimSpace(got) != want {
			var said []string
			for _, line := range strings.Split(l.hubLog.String(), "\n") {
				if strings.Contains(line, "react") || strings.Contains(line, "/beacon/") {
					said = append(said, line)
				}
			}
			t.Fatalf("the reactor did not write %s on %s within 90s of the beacon's directory changing; it holds %q.\n"+
				"what the hub said about the beacon and the reactor:\n%s", reacted, n.id, got, tail(strings.Join(said, "\n"), 20))
		}
		took := time.Since(changed).Round(100 * time.Millisecond)
		if exit, onNode := box.run(t, n, readScript(n, reacted), 2*time.Minute); exit != 0 || strings.TrimSpace(onNode) != want {
			t.Fatalf("halostat reads %q from %s on %s, and the node itself has %q (exit %d)", got, reacted, n.id, onNode, exit)
		}
		run.logf("%s: watchdirs saw %s; the reaction wrote %s %s later", n.id, trigger, reacted, took)
	}

	out, err := l.hub("jobs", "list", "--limit", "100", "--out", "json")
	if err != nil {
		t.Fatalf("jobs list: %v\n%s", err, out)
	}
	var jobs []struct {
		Fun       string `json:"fun"`
		Submitter string `json:"submitter"`
		Target    any    `json:"target"`
	}
	if err := json.Unmarshal([]byte(jsonPart(out)), &jobs); err != nil {
		t.Fatalf("jobs list printed something that is not JSON: %v\n%s", err, out)
	}
	for _, n := range windows {
		found := false
		for _, j := range jobs {
			if j.Fun == "state.apply" && j.Submitter == "reactor:react" && strings.Contains(fmt.Sprint(j.Target), n.id) {
				found = true
			}
		}
		if !found {
			t.Errorf("no state.apply job for %s submitted by reactor:react is in the job cache:\n%s", n.id, out)
		}
	}
}

// winLabOrchestrate chains every Windows node and the Linux node by
// requisite, Windows first, then Linux, then the rest of Windows, and
// writes the file last step first, so the order the run takes can only
// be the requisites'.
func winLabOrchestrate(t *testing.T, l *lab, box *mailbox, windows []labNode, linux labNode, run *winLabRun) {
	chain := append([]labNode{windows[0], linux}, windows[1:]...)
	var b strings.Builder
	for i := len(chain) - 1; i >= 0; i-- {
		fmt.Fprintf(&b, "step%d:\n  salt.state:\n    - tgt: %s\n    - sls: [stamp]\n", i, chain[i].id)
		if i > 0 {
			fmt.Fprintf(&b, "    - require:\n      - salt: step%d\n", i-1)
		}
		b.WriteString("\n")
	}
	l.write("hub/states/ordered.sls", b.String())

	out, err := l.hub("orch", "run", "ordered", "--as", "ed", "--out", "json")
	if err != nil {
		t.Fatalf("orch run ordered: %v\n%s", err, out)
	}
	var result struct {
		State string     `json:"state"`
		Steps []orchStep `json:"steps"`
	}
	if err := json.Unmarshal([]byte(jsonPart(out)), &result); err != nil {
		t.Fatalf("orch run printed something that is not JSON: %v\n%s", err, out)
	}
	if result.State != "complete" {
		t.Errorf("the orchestration is %q, want complete:\n%s", result.State, out)
	}
	if len(result.Steps) != len(chain) {
		t.Fatalf("the orchestration has %d steps, want %d:\n%s", len(result.Steps), len(chain), out)
	}
	sort.Slice(result.Steps, func(i, j int) bool { return result.Steps[i].Order < result.Steps[j].Order })
	var order []string
	for i, s := range result.Steps {
		want := chain[i]
		order = append(order, s.ID+"@"+want.id)
		if s.ID != fmt.Sprintf("step%d", i) {
			t.Fatalf("step %d of the run is %s, want step%d, as the requisites order them:\n%s", i, s.ID, i, out)
		}
		if s.Result == nil || !*s.Result {
			t.Errorf("%s on %s did not succeed:\n%s", s.ID, want.id, out)
		}
		if len(s.Nodes) != 1 || s.Nodes[0] != want.id {
			t.Errorf("%s ran on %v, want only %s", s.ID, s.Nodes, want.id)
		}
		if i > 0 && !(result.Steps[i-1].JobJID < s.JobJID) {
			t.Errorf("%s's job %q was not dispatched after %s's %q", s.ID, s.JobJID, result.Steps[i-1].ID, result.Steps[i-1].JobJID)
		}
		stamp := want.path("out/stamp")
		if want.windows() {
			stamp += ".txt"
		}
		if exit, got := box.run(t, want, readScript(want, stamp), 2*time.Minute); exit != 0 || strings.TrimSpace(got) != "stamped" {
			t.Errorf("%s holds %q on %s (exit %d) after its step, want \"stamped\"", stamp, got, want.id, exit)
		}
	}
	run.logf("orchestration ran in order %s", strings.Join(order, " -> "))
}

// winLabAPI runs test.version on every Windows node through the API and
// reads the job back by its JID and in the list.
func winLabAPI(t *testing.T, l *lab, windows []labNode, run *winLabRun) {
	password := fmt.Sprintf("windows-lab-%d", time.Now().UnixNano())
	hashCmd := exec.Command(filepath.Join(l.bin, "halostat-api"), "account", "hash")
	hashCmd.Stdin = strings.NewReader(password)
	hashOut, err := hashCmd.Output()
	if err != nil {
		t.Fatalf("halostat-api account hash: %v", err)
	}
	l.write("api/accounts.yaml", fmt.Sprintf("accounts:\n  alice:\n    hash: '%s'\n    roles: ['api-user']\n", strings.TrimSpace(string(hashOut))))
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
		Token string `json:"token"`
	}
	if err := json.Unmarshal(call("POST", "/v1/login", "",
		map[string]string{"username": "alice", "password": password, "eauth": "local"}, http.StatusOK), &login); err != nil || login.Token == "" {
		t.Fatalf("the login gave no token: %v", err)
	}

	var ids []string
	for _, n := range windows {
		ids = append(ids, n.id)
	}
	var ran struct {
		JID    string         `json:"jid"`
		Return map[string]any `json:"return"`
	}
	if err := json.Unmarshal(call("POST", "/v1/run", login.Token,
		map[string]any{"client": "local", "tgt": "win*", "fun": "test.version"}, http.StatusOK), &ran); err != nil {
		t.Fatal(err)
	}
	for _, id := range ids {
		if v, _ := ran.Return[id].(string); v == "" {
			t.Errorf("POST /v1/run of test.version on win* gave %s %v", id, ran.Return[id])
		}
	}
	if len(ran.Return) != len(ids) {
		t.Errorf("POST /v1/run on win* answered for %d nodes, want the %d Windows nodes: %v", len(ran.Return), len(ids), ran.Return)
	}
	if listed := call("GET", "/v1/jobs?limit=50", login.Token, nil, http.StatusOK); !bytes.Contains(listed, []byte(`"`+ran.JID+`"`)) {
		t.Errorf("GET /v1/jobs does not list %s: %s", ran.JID, listed)
	}
	var detail struct {
		State   string         `json:"state"`
		Returns map[string]any `json:"returns"`
	}
	if err := json.Unmarshal(call("GET", "/v1/jobs/"+ran.JID, login.Token, nil, http.StatusOK), &detail); err != nil {
		t.Fatal(err)
	}
	if detail.State != "complete" {
		t.Errorf("GET /v1/jobs/%s is %q, want complete", ran.JID, detail.State)
	}
	for _, id := range ids {
		if v, _ := detail.Returns[id].(string); v == "" {
			t.Errorf("GET /v1/jobs/%s has no return from %s: %v", ran.JID, id, detail.Returns)
		}
	}
	run.logf("API: POST /v1/run test.version on win* was %s, answered by %s, and read back complete", ran.JID, strings.Join(ids, ", "))
}

// mailbox is the lab's way to run a script on a host that halostat does
// not yet manage, or to check halostat's answer without it:
// contrib/tofu/windows-lab's agent polls cmd/<host>/<n>.<ext>, runs it,
// and writes out/<host>/<n>.txt, whose first line is `exit=<status>`.
type mailbox struct {
	base   string
	client *http.Client
	mu     sync.Mutex
	seq    map[string]int
}

func (m *mailbox) put(t *testing.T, key string, body []byte) {
	t.Helper()
	if err := m.send(key, body); err != nil {
		t.Fatal(err)
	}
}

func (m *mailbox) send(key string, body []byte) error {
	req, err := http.NewRequest(http.MethodPut, m.base+"/"+key, bytes.NewReader(body))
	if err != nil {
		return err
	}
	resp, err := m.client.Do(req)
	if err != nil {
		return fmt.Errorf("putting %s: %w", key, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		got, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("putting %s answered %d: %s", key, resp.StatusCode, got)
	}
	return nil
}

// get returns the object, or ok false when it is not there. S3 answers
// 403 rather than 404 for a missing key to a caller that cannot list;
// this bucket grants listing, so only 404 means absent.
func (m *mailbox) get(key string) ([]byte, bool, error) {
	resp, err := m.client.Get(m.base + "/" + key)
	if err != nil {
		return nil, false, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	switch {
	case err != nil:
		return nil, false, err
	case resp.StatusCode == http.StatusNotFound:
		return nil, false, nil
	case resp.StatusCode != http.StatusOK:
		return nil, false, fmt.Errorf("GET %s answered %d: %s", key, resp.StatusCode, body)
	}
	return body, true, nil
}

// next is the host's next command number: the first that has not been
// posted, found once and then counted, so a second run of this test
// against the same lab carries on where the first left off.
func (m *mailbox) next(host, ext string) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n, known := m.seq[host]
	if !known {
		n = 1
		for {
			_, ok, err := m.get(fmt.Sprintf("cmd/%s/%d.%s", host, n, ext))
			if err != nil {
				return 0, fmt.Errorf("finding %s's next command: %w", host, err)
			}
			if !ok {
				break
			}
			n++
		}
	}
	m.seq[host] = n + 1
	return n, nil
}

// try posts a script to the node's agent and waits for its output. It
// does not touch t, so a goroutine may call it.
func (m *mailbox) try(n labNode, script string, within time.Duration) (int, string, error) {
	ext := "sh"
	if n.windows() {
		ext = "ps1"
	}
	seq, err := m.next(n.id, ext)
	if err != nil {
		return 0, "", err
	}
	if err := m.send(fmt.Sprintf("cmd/%s/%d.%s", n.id, seq, ext), []byte(script)); err != nil {
		return 0, "", err
	}
	key := fmt.Sprintf("out/%s/%d.txt", n.id, seq)
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	for ctx.Err() == nil {
		body, ok, err := m.get(key)
		if err == nil && ok {
			head, rest, _ := strings.Cut(strings.ReplaceAll(string(body), "\r\n", "\n"), "\n")
			var code int
			if _, err := fmt.Sscanf(head, "exit=%d", &code); err != nil {
				return 0, rest, fmt.Errorf("%s's output %s does not start with exit=: %q", n.id, key, head)
			}
			return code, rest, nil
		}
		time.Sleep(time.Second)
	}
	return 0, "", fmt.Errorf("%s's agent did not answer command %d within %s", n.id, seq, within)
}

func (m *mailbox) run(t *testing.T, n labNode, script string, within time.Duration) (int, string) {
	t.Helper()
	exit, out, err := m.try(n, script, within)
	if err != nil {
		t.Fatal(err)
	}
	return exit, out
}

func (m *mailbox) mustRun(t *testing.T, n labNode, script string, within time.Duration) string {
	t.Helper()
	exit, out := m.run(t, n, script, within)
	if exit != 0 {
		t.Fatalf("a lab command on %s exited %d:\n%s", n.id, exit, out)
	}
	return out
}

func lastLine(s string) string {
	lines := strings.Split(strings.TrimRight(s, "\r\n"), "\n")
	return lines[len(lines)-1]
}
