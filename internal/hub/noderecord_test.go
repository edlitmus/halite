package hub

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/transport"
)

// recordCache is a node cache in a temporary directory with staleness at
// an hour, the default.
func recordCache(t *testing.T) *NodeCache {
	t.Helper()
	c, err := OpenNodeCache(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	// Reports are written after a node is attached (DIVERGENCE 5.797); the
	// writes must land before the temporary directory is removed.
	t.Cleanup(c.Flush)
	c.StaleAfter = time.Hour
	return c
}

// fileOf is the node's file as it is now, to compare with os.SameFile:
// Put replaces it by a rename, so a write is a different file.
func fileOf(t *testing.T, c *NodeCache, node string) os.FileInfo {
	t.Helper()
	info, err := os.Stat(filepath.Join(c.dir, node+".json"))
	if err != nil {
		t.Fatal(err)
	}
	return info
}

// The grains a node sends: compact, as encodeGrains writes them.
var reported = json.RawMessage(`{"os":"Ubuntu","osrelease":"24.04","num_cpus":4,"ipv4":["10.0.0.5"]}`)

// **A node that reports what the hub already holds writes nothing.** That
// is every node after a hub restart: 20,000 of them reconnecting at once,
// each rewriting its file in one directory before it counted as
// connected, and the first job waiting 65 to 85 s on UFS (DIVERGENCE
// 5.770). The held file is indented and the report compact, so this is
// also the test that the comparison is of the JSON, not the bytes.
func TestAnUnchangedReportIsNotWrittenAgain(t *testing.T) {
	c := recordCache(t)
	at := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	wrote, err := c.Record(&NodeData{NodeID: "web1.example", Grains: reported, Version: "1.0.0", LastSeen: at})
	if err != nil || !wrote {
		t.Fatalf("the first report: wrote %v, %v; want written", wrote, err)
	}
	before := fileOf(t, c, "web1.example")

	wrote, err = c.Record(&NodeData{NodeID: "web1.example", Grains: reported, Version: "1.0.0", LastSeen: at.Add(10 * time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	if wrote || !os.SameFile(before, fileOf(t, c, "web1.example")) {
		t.Errorf("the same grains and version ten minutes later were written again (wrote %v)", wrote)
	}
	held, err := c.Get("web1.example")
	if err != nil {
		t.Fatal(err)
	}
	if !held.LastSeen.Equal(at) {
		t.Errorf("LastSeen = %v, want the first report's %v", held.LastSeen, at)
	}
}

// Anything that differs is written: the grains, or the version, which a
// node reports alone after an upgrade.
func TestAChangedReportIsWritten(t *testing.T) {
	at := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	for name, next := range map[string]*NodeData{
		"grains":                           {NodeID: "web1.example", Grains: json.RawMessage(`{"os":"Ubuntu","osrelease":"26.04","num_cpus":4,"ipv4":["10.0.0.5"]}`), Version: "1.0.0", LastSeen: at.Add(time.Minute)},
		"version":                          {NodeID: "web1.example", Grains: reported, Version: "1.0.1", LastSeen: at.Add(time.Minute)},
		"no grains, where there were some": {NodeID: "web1.example", Version: "1.0.0", LastSeen: at.Add(time.Minute)},
	} {
		t.Run(name, func(t *testing.T) {
			c := recordCache(t)
			if _, err := c.Record(&NodeData{NodeID: "web1.example", Grains: reported, Version: "1.0.0", LastSeen: at}); err != nil {
				t.Fatal(err)
			}
			wrote, err := c.Record(next)
			if err != nil || !wrote {
				t.Fatalf("a report whose %s changed: wrote %v, %v; want written", name, wrote, err)
			}
			held, err := c.Get("web1.example")
			if err != nil {
				t.Fatal(err)
			}
			if held.Version != next.Version || !sameJSON(held.Grains, next.Grains) || !held.LastSeen.Equal(next.LastSeen) {
				t.Errorf("the cache holds %+v, want the new report", held)
			}
		})
	}
}

// **A skip never lets grains go stale.** LastSeen is what staleness reads,
// so an identical report is written again once the held time is half of
// grain_stale_after old: a node reporting the same grains every half hour
// is never annotated as stale, which it would be within the hour if the
// time were never refreshed.
func TestAnUnchangedReportRefreshesATimeHalfWayToStale(t *testing.T) {
	c := recordCache(t)
	at := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	if _, err := c.Record(&NodeData{NodeID: "web1.example", Grains: reported, Version: "1.0.0", LastSeen: at}); err != nil {
		t.Fatal(err)
	}
	later := at.Add(c.StaleAfter / 2)
	wrote, err := c.Record(&NodeData{NodeID: "web1.example", Grains: reported, Version: "1.0.0", LastSeen: later})
	if err != nil || !wrote {
		t.Fatalf("an identical report half of grain_stale_after later: wrote %v, %v; want written", wrote, err)
	}
	held, err := c.Get("web1.example")
	if err != nil {
		t.Fatal(err)
	}
	if !held.LastSeen.Equal(later) {
		t.Errorf("LastSeen = %v, want %v", held.LastSeen, later)
	}
}

// With staleness off, the bound is the node's default refresh interval,
// not "never": LastSeen is still shown (`tree` runner), and a time a year
// old would say something untrue.
func TestWithStalenessOffTheTimeIsStillRefreshed(t *testing.T) {
	c := recordCache(t)
	c.StaleAfter = 0
	at := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	if _, err := c.Record(&NodeData{NodeID: "web1.example", Grains: reported, LastSeen: at}); err != nil {
		t.Fatal(err)
	}
	if wrote, err := c.Record(&NodeData{NodeID: "web1.example", Grains: reported, LastSeen: at.Add(defaultRecordRefresh - time.Second)}); err != nil || wrote {
		t.Errorf("inside the default bound: wrote %v, %v; want skipped", wrote, err)
	}
	if wrote, err := c.Record(&NodeData{NodeID: "web1.example", Grains: reported, LastSeen: at.Add(defaultRecordRefresh)}); err != nil || !wrote {
		t.Errorf("at the default bound: wrote %v, %v; want written", wrote, err)
	}
}

// A node connecting twice with the same grains, through the subscribe
// handler a node uses, leaves its file as the first connection wrote it,
// and is attached both times: the skip does not cost the node its
// stream.
func TestAReconnectWithTheSameGrainsDoesNotRewriteTheNodesFile(t *testing.T) {
	nodes := recordCache(t)
	clock := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	s := &Server{Nodes: nodes, Now: func() time.Time { return clock }}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.subscribe(w, r, r.Header.Get("X-Test-Node"))
	}))
	t.Cleanup(srv.Close)

	stop, ended := openSubscribe(t, srv.URL, "web1.example", transport.SubscribeRequest{Grains: reported, Version: "1.0.0"})
	eventually(t, "the first connection to be attached", func() bool { _, ok := s.fleet().Connected()["web1.example"]; return ok })
	// Written after the node is attached (DIVERGENCE 5.797).
	nodes.Flush()
	before := fileOf(t, nodes, "web1.example")
	stop()
	<-ended

	clock = clock.Add(5 * time.Minute)
	openSubscribe(t, srv.URL, "web1.example", transport.SubscribeRequest{Grains: reported, Version: "1.0.0"})
	eventually(t, "the second connection to be attached", func() bool { _, ok := s.fleet().Connected()["web1.example"]; return ok })
	nodes.Flush()
	if !os.SameFile(before, fileOf(t, nodes, "web1.example")) {
		t.Error("the node's file was rewritten by a reconnect that reported nothing new")
	}
}
