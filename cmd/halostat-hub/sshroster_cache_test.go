package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/config"
	"github.com/halostat/halostat/internal/hub"
)

// `--roster cache` is "the nodes the hub has heard of, with the grains
// they reported" (handbook chapter 17), and the hub records those in
// cache_dir/nodes. The roster read state_dir/nodes, a directory nothing
// writes, so on any hub whose state_dir and cache_dir differ -- every
// default install: /var/lib/halostat and /var/cache/halostat -- it listed no
// node at all, and made the empty directory in passing.
func TestTheCacheRosterReadsTheNodesTheHubRecorded(t *testing.T) {
	base := t.TempDir()
	state, cache := filepath.Join(base, "state"), filepath.Join(base, "cache")
	cfgPath := filepath.Join(base, "hub.yaml")
	if err := os.WriteFile(cfgPath, []byte("state_dir: "+state+"\ncache_dir: "+cache+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(config.Hub, config.LoadOptions{Path: cfgPath, Root: base})
	if err != nil {
		t.Fatal(err)
	}

	// Recorded as the hub records it: through the directory serve opens.
	recorded, err := hub.OpenNodeCache(nodeCacheDir(cfg))
	if err != nil {
		t.Fatal(err)
	}
	grains, _ := json.Marshal(map[string]any{"os": "FreeBSD"})
	if err := recorded.Put(&hub.NodeData{NodeID: "web1.example", Grains: grains, LastSeen: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if got := nodeCacheDir(cfg); got != filepath.Join(cache, "nodes") {
		t.Fatalf("the hub's node cache is %s; want it under cache_dir, %s", got, cache)
	}

	r, err := rosterFromCache(&hubContext{cfg: cfg})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Targets) != 1 || r.Targets[0].ID != "web1.example" {
		t.Fatalf("the cache roster lists %v; want the one node the hub recorded, web1.example", r.IDs())
	}
	if got, ok := r.Targets[0].Grains.Get("os"); !ok || got != "FreeBSD" {
		t.Errorf("web1.example's roster entry has grain os = %v; want FreeBSD, as the hub recorded", got)
	}
	if _, err := os.Stat(filepath.Join(state, "nodes")); err == nil {
		t.Error("reading the roster made state_dir/nodes, a directory nothing writes")
	}
}
