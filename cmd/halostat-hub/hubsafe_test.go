package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/halostat/halostat/internal/cli"
	"github.com/halostat/halostat/internal/doctor"
	"github.com/halostat/halostat/internal/roster"
)

// A pillar template is rendered on the hub, and SPEC 25.5 gives it a
// `salt` dispatcher restricted to functions with no effect on the hub
// host. Both of the hub's pillar compilers -- the one `serve` and `ssh`
// share through pillarOptions, and the doctor's -- were handed the whole
// execution registry instead, so a pillar SLS calling `cmd.run` ran a
// command on the hub as the hub's own account. That turns "can write the
// pillar tree" into "runs code beside the CA keys and every node's
// pillar". DIVERGENCE 5.813.
//
// Each test asks for the command and then looks for its effect on disk,
// because an error message alone would pass for a dispatcher that ran
// the command and then failed on something else.

// The marker the command would create, and a pillar tree that asks for
// it. cmd.run is the call the audit named; file.touch is the same harm
// without a shell, so a fix that filtered only `cmd.*` would still fail.
func hubSafeTree(t *testing.T) (pillarRoot, marker, touched string) {
	t.Helper()
	base := t.TempDir()
	marker = filepath.Join(base, "ran-on-the-hub")
	touched = filepath.Join(base, "touched-on-the-hub")
	pillarRoot = filepath.Join(base, "pillar")
	if err := os.MkdirAll(pillarRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(pillarRoot, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("top.sls", "base:\n  '*':\n    - common\n")
	write("common.sls", "ran: {{ salt['cmd.run']('touch "+filepath.ToSlash(marker)+"') }}\n"+
		"touched: {{ salt['file.touch']('"+filepath.ToSlash(touched)+"') }}\n")
	return pillarRoot, marker, touched
}

func assertNotRun(t *testing.T, marker, touched string) {
	t.Helper()
	for _, p := range []string{marker, touched} {
		if _, err := os.Stat(p); err == nil {
			t.Errorf("a pillar template changed the hub host: %s exists", p)
		} else if !os.IsNotExist(err) {
			t.Fatalf("stat %s: %v", p, err)
		}
	}
}

// The compiler `serve` and `ssh` use. inlinePillar reaches pillarOptions
// the same way serving an enrolled node does, which is the point of the
// one function (DIVERGENCE 5.267).
func TestAPillarTemplateCannotRunACommandOnTheHub(t *testing.T) {
	pillarRoot, marker, touched := hubSafeTree(t)
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "hub.yaml"),
		[]byte("pillar_roots:\n  base:\n    - "+filepath.ToSlash(pillarRoot)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	args := &cli.Args{Flags: map[string]string{"root": root}}
	h := openHubForConfig(args)

	_, _, err := inlinePillar(h, roster.Target{ID: "agentless.example.invalid"}, args)
	assertNotRun(t, marker, touched)
	if err == nil {
		t.Fatal("a pillar asking for cmd.run on the hub compiled")
	}
	if !strings.Contains(err.Error(), "cmd.run") {
		t.Errorf("the refusal does not name the function: %v", err)
	}
}

// The doctor compiles the same tree with a compiler of its own, so it
// needs the same dispatcher: a check run as root by an operator is the
// worst place for the pillar tree to reach a shell.
func TestTheDoctorsPillarCheckCannotRunACommandOnTheHub(t *testing.T) {
	pillarRoot, marker, touched := hubSafeTree(t)
	body, err := os.ReadFile(filepath.Join(pillarRoot, "common.sls"))
	if err != nil {
		t.Fatal(err)
	}
	res := hubDoctorPillar(t, "", "base:\n  '*':\n    - common\n", map[string]string{"common.sls": string(body)})
	assertNotRun(t, marker, touched)
	if res.Status == doctor.Pass {
		t.Fatalf("the doctor passed a pillar that asks for cmd.run: %q", res.Detail)
	}
}
