package hub

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/transport"
)

// A relay's update is answered, and the node cache answers with the grains
// it named, while the writes of those grains to the nodes' files have not
// even started -- as a direct node's connection has been since DIVERGENCE
// 5.797.
//
// recordSubordinates wrote each node's file before the next, and the update
// was answered only after the last. A relay sends its fleet in parts of
// 1,000 nodes, one at a time, so whenever the hub's held records were older
// than half of grain_stale_after, or absent, every part waited for 1,000
// synced writes in a row. On AWS (RL9) a middle relay's reset went at one
// part every 8.3 s, and the relay looked dead for the whole of it
// (DIVERGENCE 5.808.8, 5.808.12).
func TestARelaysUpdateIsAnsweredBeforeItsNodesGrainsAreWritten(t *testing.T) {
	s, cache := memoHub(t, 0)
	s.Policy = allowEverything(t)
	s.AcceptRelays = true
	s.RelaySubordinates = map[string][]string{"relay1.example": {"r*"}}
	release, held := holdNodeWrites(t, false)
	defer release()

	const n = 50
	subs := make([]transport.Subordinate, n)
	for i := range subs {
		id := fmt.Sprintf("r%02d.example", i)
		subs[i] = transport.Subordinate{NodeID: id, Grains: grainsOf("db"), Version: "1.0.0"}
	}
	body, _ := json.Marshal(transport.RelayUpdate{Reset: true, Subordinates: subs})
	answered := make(chan int, 1)
	go func() {
		rec := httptest.NewRecorder()
		s.relayUpdate(rec, httptest.NewRequest("POST", transport.PathRelay, bytes.NewReader(body)), "relay1.example")
		answered <- rec.Code
	}()
	select {
	case <-held:
	case <-time.After(10 * time.Second):
		t.Fatal("no node's grains were ever written")
	}
	select {
	case code := <-answered:
		if code != http.StatusOK {
			t.Fatalf("the update answered %d", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the relay's update was not answered while its nodes' writes were held")
	}
	// What a dispatch reads. The fleet holds an update from a relay with no
	// stream open (5.533), so a match is not what this looks at.
	for _, sub := range subs {
		if data, err := cache.Get(sub.NodeID); err != nil || roleOf(t, data.Grains) != "db" {
			t.Fatalf("while the writes were held, %s read as %+v, %v", sub.NodeID, data, err)
		}
	}

	release()
	cache.Flush()
	for _, sub := range subs {
		data, err := cache.getFile(sub.NodeID)
		if err != nil || roleOf(t, data.Grains) != "db" || data.Version != "1.0.0" {
			t.Fatalf("%s's file after the writes: %+v, %v", sub.NodeID, data, err)
		}
	}
}
