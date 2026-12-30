package hub

import (
	"context"
	"errors"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/keystore"
)

// routesServer is a hub with one directly accepted node that keeps its
// relay routes in file, and lets relay1.example claim web*.
func routesServer(t *testing.T, file string) *Server {
	t.Helper()
	store, err := keystore.Open(t.TempDir() + "/keys")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Put(&keystore.Record{
		NodeID: "db1.example", State: keystore.Accepted,
		Fingerprint: "aa", NotAfter: time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	return &Server{
		Authority:         &keystore.Authority{Store: store},
		RelaySubordinates: map[string][]string{"relay1.example": {"web*"}},
		RelayRoutesFile:   file,
	}
}

// serveUntilStopped runs s.Serve on a loopback listener and returns the
// function that stops it gracefully and waits.
func serveUntilStopped(t *testing.T, s *Server) (stop func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, ln) }()
	return func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("Serve: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("Serve did not return after its context ended")
		}
	}
}

// A job sent after an upstream restarts, before its relays have reconnected
// and reported, counts their nodes absent, as a job sent while a relay is
// down does.
//
// It left them out instead: the upstream knew a relay's nodes only from what
// the relay had said in this run. On beastie, with two relays of 4,000 nodes,
// a ping sent 2 s after the upstream started matched no node at all, and one
// aimed at `*` would have gone to the directly connected nodes and said
// nothing of the 8,000 (DIVERGENCE 5.808.23).
func TestAJobSentBeforeTheRelaysReportAfterARestartCountsTheirNodesAbsent(t *testing.T) {
	file := filepath.Join(t.TempDir(), "relay-routes.json")
	before := routesServer(t, file)
	stop := serveUntilStopped(t, before)
	before.fleet().attach("relay1.example", nowForTest())
	before.fleet().Relay("relay1.example", []string{"web1.example", "web2.example"})
	// A route relay_subordinates no longer allows once the hub restarts:
	// its relay is taken out of the configuration below.
	before.fleet().attach("relay2.example", nowForTest())
	before.fleet().Relay("relay2.example", []string{"web9.example"})
	before.RelaySubordinates["relay2.example"] = []string{"web9*"}
	stop()

	after := routesServer(t, file)
	stop = serveUntilStopped(t, after)
	defer stop()
	deadline := time.Now().Add(5 * time.Second)
	for !after.fleet().Targetable("web1.example") && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}

	ids, err := after.targetableNodes()
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"db1.example", "web1.example", "web2.example"}; !reflect.DeepEqual(ids, want) {
		t.Errorf("targetable before the relay reports = %v, want %v", ids, want)
	}
	if absent := after.fleet().Absent([]string{"web1.example", "web2.example"}); !reflect.DeepEqual(absent, []string{"web1.example", "web2.example"}) {
		t.Errorf("Absent before the relay reports = %v, want both", absent)
	}
	if via, ok := after.fleet().HeldBy("web1.example"); !ok || via != "relay1.example" {
		t.Errorf("HeldBy(web1) = %q, %v; want relay1.example", via, ok)
	}
	if _, err := os.Stat(file); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the saved routes are still there after a start read them (%v); a later start would read them again", err)
	}
}

// What was restored ends when the relay speaks for the node, when it says
// the node left, and when its time runs out, so that a node that left its
// relay while the hub was down is not absent from every job for good.
func TestARestoredNodeEndsWhenItsRelaySpeaksOrItsTimeRunsOut(t *testing.T) {
	now := nowForTest()
	f := newFleet()
	f.now = func() time.Time { return now }
	f.Restore(map[string]string{
		"web1.example": "relay1.example",
		"web2.example": "relay1.example",
		"web3.example": "relay1.example",
	}, now.Add(restoredRouteGrace))
	f.attach("relay1.example", now)

	// The relay's first update is a reset naming only web1; it says web2
	// left. web3 it does not mention.
	f.RelayChange("relay1.example", true, []string{"web1.example"}, nil, nil)
	f.RelayChange("relay1.example", false, nil, nil, []string{"web2.example"})

	if absent := f.Absent([]string{"web1.example"}); len(absent) != 0 {
		t.Errorf("web1, which the relay named, is absent: %v", absent)
	}
	// Lost is what a middle relay reports upstream as absent, so a node
	// that is reachable again must not be in it.
	if _, ok := f.Lost()["web1.example"]; ok {
		t.Error("web1, which the relay named, is still listed as lost")
	}
	if f.Targetable("web2.example") {
		t.Error("web2, which the relay said left, is still targetable")
	}
	if !f.Targetable("web3.example") {
		t.Error("web3, which nothing has spoken for yet, is not targetable before its time runs out")
	}

	now = now.Add(restoredRouteGrace)
	if f.Targetable("web3.example") {
		t.Error("web3 is still targetable once its time has run out")
	}
	if _, ok := f.Lost()["web3.example"]; ok {
		t.Error("web3 is still listed as lost once its time has run out")
	}
}
