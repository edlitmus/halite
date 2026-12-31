package main

import (
	"encoding/json"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/config"
	"github.com/halostat/halostat/internal/policy"
	"github.com/halostat/halostat/internal/schedule"
	"github.com/halostat/halostat/internal/value"
)

// contrib/examples/tree is a tree halostat manages itself with: every
// node's node.yaml and schedule, the hub's and the API's configuration and
// policy on the hub host, the certificates nothing renews by itself, and a
// signer that signs extensions. It is documentation an operator copies,
// so it is held to compiling, for every role it names and on both kinds of
// platform its map distinguishes, and what it writes is held to being
// configuration halostat accepts: every node.yaml, hub.yaml and api.yaml it
// would serialize loads with no warning, its policy loads with no warning,
// and every node's schedule parses -- a schedule that does not stops the
// agent from starting.
//
// This compiles; it does not apply. Nearly every state here writes under
// /etc or /usr/local/etc and drives a service manager, which a test run as
// a user on a developer's machine cannot do, and the restart and
// publication steps have not been run by this project. The tree's
// README says so, state by state. DIVERGENCE 5.262.
func TestTheExampleTreeCompilesForEveryRole(t *testing.T) {
	tree := filepath.Join("..", "..", "contrib", "examples", "tree")
	states, pillar := filepath.Join(tree, "states"), filepath.Join(tree, "pillar")

	roles := []struct {
		id   string
		sls  []string // empty is the highstate
		want []string
	}{
		{"web1.example.com", nil, []string{
			"halostat node configuration", "halostat node restart when its configuration changes", "halostat node agent"}},
		{"hub.example.com", nil, []string{
			"halostat node configuration", "halostat hub configuration", "halostat hub policy", "halostat hub service",
			"halostat api configuration", "halostat api service"}},
		{"hub.example.com", []string{"halostat.certs"}, []string{
			"halostat api ca", "halostat api serving certificate", "halostat api operator certificate", "halostat api service"}},
		{"signer.example.com", nil, []string{
			"halostat node configuration", "halostat signing key", "halostat publish signed extensions"}},
		{"signer.example.com", []string{"halostat.signer"}, []string{
			"halostat signing key", "halostat sign hello 1.0.0", "halostat publish signed extensions"}},
	}
	for _, kernel := range []struct{ name, conf string }{
		{"FreeBSD", "/usr/local/etc/halostat"},
		{"Linux", "/etc/halostat"},
	} {
		// The kernel grain decides the paths and service names; a static
		// grain overrides what this machine is.
		cfgDir := t.TempDir()
		cfg := filepath.Join(cfgDir, "node.yaml")
		if err := os.WriteFile(cfg, []byte("grains:\n  kernel: "+kernel.name+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		for _, role := range roles {
			args := append([]string{"state", "show_lowstate"}, role.sls...)
			args = append(args, "--local", "--file-root", states, "--pillar-root", pillar,
				"--root", t.TempDir(), "--config", cfg, "--id", role.id, "--out", "json")
			got := run(t, args...)
			label := kernel.name + " " + role.id + " " + strings.Join(role.sls, ",")
			if got.code != 0 {
				t.Errorf("%s: the tree does not compile:\n%s", label, got.stderr)
				continue
			}
			var chunks []map[string]any
			if err := json.Unmarshal([]byte(got.stdout), &chunks); err != nil {
				t.Fatalf("%s: %v\n%s", label, err, got.stdout)
			}
			ids := map[string]bool{}
			for _, c := range chunks {
				ids[c["__id__"].(string)] = true
				if c["state"] == "file" && c["fun"] == "serialize" {
					checkWrittenConfig(t, label, kernel.conf, c)
				}
			}
			for _, w := range role.want {
				if !ids[w] {
					t.Errorf("%s: no state %q", label, w)
				}
			}
		}
	}
}

// checkWrittenConfig loads what one file.serialize would write the way the
// program that reads it does, and fails on anything it would warn about.
func checkWrittenConfig(t *testing.T, label, conf string, chunk map[string]any) {
	t.Helper()
	name, _ := chunk["name"].(string)
	// A path on the machine the tree manages, so slash-separated
	// whatever this test runs on: filepath would turn it into
	// backslashes on Windows and compare it with a slash path.
	if path.Dir(name) != conf {
		t.Errorf("%s: %s is not under this platform's config root %s", label, name, conf)
	}
	body, err := json.Marshal(chunk["dataset"])
	if err != nil {
		t.Fatal(err)
	}
	// JSON is YAML, so the loaders read it as they would the file.
	file := filepath.Join(t.TempDir(), path.Base(name))
	if err := os.WriteFile(file, body, 0o644); err != nil {
		t.Fatal(err)
	}
	var role config.Role
	switch path.Base(name) {
	case "policy.yaml":
		_, warnings, err := policy.Load(body, file)
		if err != nil || len(warnings) > 0 {
			t.Errorf("%s: the policy it writes does not load cleanly: %v %v", label, err, warnings)
		}
		return
	case "node.yaml":
		role = config.Node
	case "hub.yaml":
		role = config.Hub
	case "api.yaml":
		role = config.API
	default:
		t.Errorf("%s: serializes %s, which this test does not know how to check", label, name)
		return
	}
	loaded, err := config.Load(role, config.LoadOptions{Path: file, DropInDir: t.TempDir()})
	if err != nil {
		t.Errorf("%s: %s does not load: %v", label, name, err)
		return
	}
	if len(loaded.Warnings) > 0 {
		t.Errorf("%s: %s loads with warnings: %v", label, name, loaded.Warnings)
	}
	if role == config.Node {
		if raw, ok := loaded.Get("schedule"); ok {
			if _, err := schedule.Parse(value.Deep(raw), time.UTC); err != nil {
				t.Errorf("%s: the schedule it writes does not parse, so the agent would not start: %v", label, err)
			}
		}
	}
}

// The example tree's deferred node restart is the command each init
// system has: daemon(8) on FreeBSD, systemd-run where systemd runs, and
// setsid with the init script on OpenRC and sysvinit.
//
// halostat/node.sls used to send every kernel that was not FreeBSD to
// systemd-run, which neither Alpine nor a sysvinit Debian has, so a
// changed node.yaml there wrote the file and failed the restart (issue
// 812). The branch is now on the `init` grain, which is `systemd` only
// when /run/systemd/system exists, and is PID 1's name otherwise. The
// grain is set statically here, as the kernel is above, so this machine's
// own init does not decide.
//
// This compiles the state; it runs none of the commands. The setsid line
// is the one the lab ran from a job on both rows (DIVERGENCE 5.708), and
// then ran from this file on both (5.719.3).
func TestTheExampleTreeRestartsTheNodeTheWayItsInitCan(t *testing.T) {
	tree := filepath.Join("..", "..", "contrib", "examples", "tree")
	states, pillar := filepath.Join(tree, "states"), filepath.Join(tree, "pillar")
	for _, tc := range []struct{ kernel, init, want string }{
		{"FreeBSD", "init", "daemon -f /bin/sh -c 'sleep 30; service halostat_node restart'"},
		{"Linux", "systemd", "systemd-run --on-active=30 --unit=halostat-node-restart systemctl restart halostat-node"},
		// Alpine's PID 1 is busybox init, and a sysvinit Debian's is init:
		// both are `init` in /proc/1/comm. openrc-init is named for the
		// other way OpenRC can boot.
		{"Linux", "init", "setsid sh -c 'sleep 30; /etc/init.d/halostat-node restart' </dev/null >/dev/null 2>&1 &"},
		{"Linux", "openrc-init", "setsid sh -c 'sleep 30; /etc/init.d/halostat-node restart' </dev/null >/dev/null 2>&1 &"},
	} {
		label := tc.kernel + "/" + tc.init
		cfg := filepath.Join(t.TempDir(), "node.yaml")
		body := "grains:\n  kernel: " + tc.kernel + "\n  init: " + tc.init + "\n"
		if err := os.WriteFile(cfg, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		got := run(t, "state", "show_lowstate", "halostat.node", "--local", "--file-root", states,
			"--pillar-root", pillar, "--root", t.TempDir(), "--config", cfg,
			"--id", "web1.example.com", "--out", "json")
		if got.code != 0 {
			t.Errorf("%s: halostat.node does not compile:\n%s", label, got.stderr)
			continue
		}
		var chunks []map[string]any
		if err := json.Unmarshal([]byte(got.stdout), &chunks); err != nil {
			t.Fatalf("%s: %v\n%s", label, err, got.stdout)
		}
		found := false
		for _, c := range chunks {
			if c["__id__"] != "halostat node restart when its configuration changes" {
				continue
			}
			found = true
			if c["name"] != tc.want {
				t.Errorf("%s: the restart is %q, want %q", label, c["name"], tc.want)
			}
		}
		if !found {
			t.Errorf("%s: no restart state in halostat.node", label)
		}
	}
}
