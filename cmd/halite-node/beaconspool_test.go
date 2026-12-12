package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/edlitmus/halite/internal/config"
	"github.com/edlitmus/halite/internal/relay"
	"github.com/edlitmus/halite/internal/transport"
)

// hubAway is the hub's event endpoint as a node sees it: it takes events
// while err is nil and refuses every one with err otherwise.
type hubAway struct {
	mu   sync.Mutex
	err  error
	tags []string
	data []map[string]any
}

func (h *hubAway) Send(tag string, data map[string]any) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.err != nil {
		return h.err
	}
	h.tags = append(h.tags, tag)
	h.data = append(h.data, data)
	return nil
}

func (h *hubAway) set(err error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.err = err
}

func (h *hubAway) delivered() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.tags...)
}

func beaconSpooling(t *testing.T) (*node, *hubAway) {
	t.Helper()
	n := nodeForEvidence(t, "")
	n.openBeaconSpool()
	if n.beaconSpool == nil {
		t.Fatal("no beacon spool opened")
	}
	hub := &hubAway{err: errors.New("connection refused")}
	n.events = hub
	return n, hub
}

func TestABeaconEventTheHubCannotTakeIsSentWhenItCan(t *testing.T) {
	n, hub := beaconSpooling(t)

	if err := n.sendBeaconEvent("beacon/diskusage/root", map[string]any{"percent": int64(97)}); err != nil {
		t.Fatalf("the engine was told %v of an event that was kept", err)
	}
	if n.beaconSpool.files.Count() != 1 {
		t.Fatalf("%d events kept while the hub was away, want 1", n.beaconSpool.files.Count())
	}

	hub.set(nil)
	n.beaconSpool.mu.Lock()
	n.sendKeptEvents(context.Background())
	n.beaconSpool.mu.Unlock()
	if got := hub.delivered(); len(got) != 1 || got[0] != "beacon/diskusage/root" || n.beaconSpool.files.Count() != 0 {
		t.Errorf("delivered %v with %d still kept, want the one event and none", got, n.beaconSpool.files.Count())
	}
}

// Sent twice is the other way to get this wrong: a drain that does not
// remove what it sent says it again at every tick.
func TestAKeptBeaconEventIsSentOnce(t *testing.T) {
	n, hub := beaconSpooling(t)
	_ = n.sendBeaconEvent("beacon/load", nil)
	hub.set(nil)
	for range 3 {
		n.beaconSpool.mu.Lock()
		n.sendKeptEvents(context.Background())
		n.beaconSpool.mu.Unlock()
	}
	if got := hub.delivered(); len(got) != 1 {
		t.Errorf("delivered %v, want one", got)
	}
}

func TestAnEventAfterTheHubReturnsDoesNotOvertakeTheKeptOnes(t *testing.T) {
	n, hub := beaconSpooling(t)
	_ = n.sendBeaconEvent("beacon/first", nil)
	_ = n.sendBeaconEvent("beacon/second", nil)

	hub.set(nil)
	if err := n.sendBeaconEvent("beacon/third", nil); err != nil {
		t.Fatal(err)
	}
	got := hub.delivered()
	if len(got) != 3 || got[0] != "beacon/first" || got[1] != "beacon/second" || got[2] != "beacon/third" {
		t.Errorf("delivered %v, want first, second, third in that order", got)
	}
}

// A node restarted while the hub is away must still owe the hub the event.
func TestAKeptBeaconEventSurvivesTheNodeRestarting(t *testing.T) {
	n, _ := beaconSpooling(t)
	_ = n.sendBeaconEvent("beacon/service/sshd", map[string]any{"big": int64(9007199254740993)})

	reopened, err := relay.OpenSpool(filepath.Join(n.cfg.String("state_dir", config.DefaultStateDir), "beacon-spool"), 0)
	if err != nil {
		t.Fatal(err)
	}
	after, hub := beaconSpooling(t)
	after.beaconSpool = &beaconSpool{files: reopened}
	hub.set(nil)
	after.beaconSpool.mu.Lock()
	after.sendKeptEvents(context.Background())
	after.beaconSpool.mu.Unlock()

	if got := hub.delivered(); len(got) != 1 {
		t.Fatalf("delivered %v after a restart, want the kept event", got)
	}
	encoded, _ := json.Marshal(hub.data[0])
	if string(encoded) != `{"big":9007199254740993}` {
		t.Errorf("payload came back as %s, want the 64-bit integer intact", encoded)
	}
}

// A refusal is final, and one left in the spool would block the rest.
func TestAKeptBeaconEventTheHubRefusesIsDropped(t *testing.T) {
	n, hub := beaconSpooling(t)
	_ = n.sendBeaconEvent("beacon/x", nil)
	hub.set(&transport.RefusedError{Path: transport.PathEvent, Status: http.StatusForbidden})
	n.beaconSpool.mu.Lock()
	n.sendKeptEvents(context.Background())
	n.beaconSpool.mu.Unlock()
	if n.beaconSpool.files.Count() != 0 {
		t.Errorf("a refused event is still kept")
	}
}

func TestABeaconEventTheHubRefusesIsNotKept(t *testing.T) {
	n, hub := beaconSpooling(t)
	hub.set(&transport.RefusedError{Path: transport.PathEvent, Status: http.StatusForbidden})
	if err := n.sendBeaconEvent("beacon/x", nil); err == nil {
		t.Error("the engine was told nothing of an event the hub refused")
	}
	if n.beaconSpool.files.Count() != 0 {
		t.Errorf("%d kept, want none: retrying a refusal is arguing with the hub", n.beaconSpool.files.Count())
	}
}

// Through startBeacons rather than sendBeaconEvent, so that the engine is
// shown to send by the spooling path: a test of the helper alone passes
// with the engine still wired to n.sendEvent.
func TestABeaconThatFiresWhileTheHubIsAwayReachesItAfterwards(t *testing.T) {
	n := nodeWithBrokenPillar(t)
	root := t.TempDir()
	cfg, err := config.Load(config.Node, config.LoadOptions{Path: writeConfig(t, root,
		"state_dir: "+filepath.ToSlash(root)+"\nbeacon_tick: 100ms\nbeacons:\n  diskusage:\n    - interval: 1\n    - on_change_only: false\n    - '"+filepath.ToSlash(root)+"': 0%\n")})
	if err != nil {
		t.Fatal(err)
	}
	hub := &hubAway{err: errors.New("connection refused")}
	n.cfg, n.root, n.events = cfg, root, hub
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	n.startBeacons(ctx)

	kept := func() int {
		n.beaconSpool.mu.Lock()
		defer n.beaconSpool.mu.Unlock()
		if n.beaconSpool == nil {
			return 0
		}
		return n.beaconSpool.files.Count()
	}
	deadline := time.Now().Add(10 * time.Second)
	for kept() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the beacon fired and nothing was kept while the hub was away")
		}
		time.Sleep(50 * time.Millisecond)
	}
	hub.set(nil)
	for len(hub.delivered()) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the hub came back and was never given what the beacon saw")
		}
		time.Sleep(50 * time.Millisecond)
	}
}
