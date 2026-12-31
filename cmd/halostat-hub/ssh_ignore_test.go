package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/halostat/halostat/internal/cli"
	"github.com/halostat/halostat/internal/roster"
)

// An agentless state run sends the tree as the hub serves it:
// file_ignore_glob and file_ignore_regex hide a file from it as they hide
// it from every node. It read file_roots alone, so a hidden secret went to
// every target (finding 23 of the 2026-12-10 audit, DIVERGENCE 5.927).
func TestAnAgentlessRunSendsNoFileTheHubHides(t *testing.T) {
	root := t.TempDir()
	tree := filepath.Join(root, "salt")
	if err := os.MkdirAll(filepath.Join(tree, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"top.sls": "base: {}\n", "secret.key": "hidden by glob\n", ".git/config": "hidden by regex\n",
	} {
		if err := os.WriteFile(filepath.Join(tree, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "hub.yaml"), []byte(
		"file_roots:\n  base:\n    - "+tree+"\nstate_dir: "+filepath.Join(root, "state")+"\n"+
			"file_ignore_glob: ['*.key']\nfile_ignore_regex: ['^\\.git/']\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	args := &cli.Args{Flags: map[string]string{"root": root}}
	h := openHubForConfig(args)
	t.Cleanup(h.closeAgentlessPillar)

	body, err := sshRequest(h, roster.Target{ID: "web1"}, "1", "state.apply", nil, nil, args)
	if err != nil {
		t.Fatal(err)
	}
	var req struct {
		Files map[string]string `json:"files"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		t.Fatal(err)
	}
	if _, ok := req.Files["top.sls"]; !ok {
		t.Fatalf("the tree was not sent at all: %v", keysOf(req.Files))
	}
	for _, hidden := range []string{"secret.key", ".git/config"} {
		if _, ok := req.Files[hidden]; ok {
			t.Errorf("%s, which the hub hides, was sent to the target", hidden)
		}
	}
}

func keysOf(m map[string]string) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}
