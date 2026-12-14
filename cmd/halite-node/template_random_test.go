package main

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

// **A node keys its templates' random filters from its own pki_dir**
// (DIVERGENCE 5.799), through the real command, so a node that stopped
// calling useTemplateRandomKey fails here rather than drawing from
// crypto/rand -- a phantom diff on every run -- with every unit test
// still passing. Two runs with one pki_dir draw the same value and leave
// a key there; a run with another pki_dir, another key, draws another.
func TestTheNodeKeysTemplateRandomnessFromItsPKIDir(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "r.sls"),
		[]byte("r:\n  test.nop:\n    - name: drew-{{ 'x' | random_hash }}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	draw := func(pkiDir string) string {
		t.Helper()
		cfgDir := t.TempDir()
		cfg := filepath.Join(cfgDir, "node.yaml")
		if err := os.WriteFile(cfg, []byte("pki_dir: "+pkiDir+"\nid: node1\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		got := run(t, "call", "state.show_sls", "r", "--local", "--file-root", root,
			"--pillar-root", t.TempDir(), "--root", cfgDir, "--config", cfg)
		if got.code != 0 {
			t.Fatalf("show_sls: %+v", got)
		}
		m := regexp.MustCompile(`drew-([0-9a-f]{64})`).FindStringSubmatch(got.stdout)
		if m == nil {
			t.Fatalf("no drawn value in %q", got.stdout)
		}
		return m[1]
	}

	pki := filepath.Join(t.TempDir(), "pki")
	first, second := draw(pki), draw(pki)
	if first != second {
		t.Errorf("two runs on one node drew %s then %s", first, second)
	}
	if fi, err := os.Stat(filepath.Join(pki, "node", "template-random.key")); err != nil || fi.Size() != 32 {
		t.Errorf("pki_dir holds no 32-byte template-random.key: %v", err)
	}
	if other := draw(filepath.Join(t.TempDir(), "pki")); other == first {
		t.Errorf("a node with another key drew the same value %s", other)
	}
}
