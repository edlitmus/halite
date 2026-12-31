package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/halostat/halostat/internal/cli"
	"github.com/halostat/halostat/internal/render"
)

// **Both ways a hub starts key its templates' random filters from its
// pki_dir** (DIVERGENCE 5.799): openHubForConfig, for the commands that
// read settings, and openHub, for serve and everything that holds the
// CA. A hub that stopped calling useTemplateRandomKey from either would
// render pillar whose random draws change on every compile, and no
// render-package test would notice. `--pki-dir` moves the key with the
// CA rather than leaving it in the configured directory.
func TestBothHubConstructorsKeyTemplateRandomness(t *testing.T) {
	for _, c := range []struct {
		name string
		open func(*cli.Args)
		flag bool
	}{
		{"openHubForConfig", func(a *cli.Args) { openHubForConfig(a) }, false},
		{"openHub", func(a *cli.Args) { openHub(a, true) }, false},
		{"openHub --pki-dir", func(a *cli.Args) { openHub(a, true) }, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			render.UseRandomKey(nil)
			t.Cleanup(func() { render.UseRandomKey(nil) })
			root := t.TempDir()
			configured := filepath.Join(root, "pki")
			cfg := filepath.Join(root, "hub.yaml")
			body := "pki_dir: " + configured + "\nstate_dir: " + filepath.Join(root, "state") +
				"\ncache_dir: " + filepath.Join(root, "cache") + "\n"
			if err := os.WriteFile(cfg, []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
			argv := []string{"--config", cfg, "--root", root}
			want := filepath.Join(configured, "hub")
			if c.flag {
				want = filepath.Join(root, "flagged-pki", "hub")
				argv = append(argv, "--pki-dir", filepath.Join(root, "flagged-pki"))
			}
			args, err := cli.Parse(argv)
			if err != nil {
				t.Fatal(err)
			}
			c.open(args)

			opts := render.Options{NodeID: "node1", File: "pillar/web.sls"}
			seed := opts.TemplateRandomSeed()
			if seed == "" {
				t.Fatal("the hub left its templates with no key; every compile would draw anew")
			}
			if fi, err := os.Stat(filepath.Join(want, render.RandomKeyFile)); err != nil || fi.Size() != 32 {
				t.Errorf("no 32-byte key in %s: %v", want, err)
			}
			if again := opts.TemplateRandomSeed(); again != seed {
				t.Error("the seed changed between two renders")
			}
		})
	}
}
