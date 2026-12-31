package hub

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"

	"github.com/halostat/halostat/internal/transport"
)

func relayedBy(f *Fleet, relayID string) string {
	var out []string
	for node, via := range f.Relayed() {
		if via == relayID {
			out = append(out, node)
		}
	}
	sort.Strings(out)
	return strings.Join(out, ",")
}

// **An update is a change.** With reset the relay's nodes become the
// update's; without, the update's join them and its Left leave. The fleet
// replaced the whole set on every update, which is what made every update
// carry every node (DIVERGENCE 5.777).
func TestARelayUpdateIsAChange(t *testing.T) {
	f := newFleet()
	f.attach("relay1.example", nowForTest())
	f.RelayChange("relay1.example", true, []string{"a", "b", "c"}, nil, nil)
	f.RelayChange("relay1.example", false, []string{"d"}, nil, []string{"b"})
	if got := relayedBy(f, "relay1.example"); got != "a,c,d" {
		t.Errorf("after a reset of a,b,c and a change adding d and losing b, the relay has %q", got)
	}
	f.RelayChange("relay1.example", true, []string{"e"}, nil, nil)
	if got := relayedBy(f, "relay1.example"); got != "e" {
		t.Errorf("a reset to e left the relay with %q", got)
	}
}

// Parts that arrive before the relay's stream wait for it together, and a
// later change is folded into what waits rather than replacing it: a relay
// sends its parts concurrently with opening the stream.
func TestPartsThatArriveBeforeTheStreamWaitTogether(t *testing.T) {
	f := newFleet()
	f.RelayChange("relay1.example", true, []string{"a", "b"}, nil, nil)
	f.RelayChange("relay1.example", false, []string{"c"}, nil, []string{"a"})
	f.attach("relay1.example", nowForTest())
	if got := relayedBy(f, "relay1.example"); got != "b,c" {
		t.Errorf("after the stream attached the relay has %q, want b,c", got)
	}
}

func postRelayChange(t *testing.T, s *Server, relayID string, u transport.RelayUpdate) *httptest.ResponseRecorder {
	t.Helper()
	body, _ := json.Marshal(u)
	rec := httptest.NewRecorder()
	s.relayUpdate(rec, httptest.NewRequest("POST", transport.PathRelay, bytes.NewReader(body)), relayID)
	return rec
}

// **A part as large as a relay sends is read.** The upstream read an
// update under MaxGrainsPayload, one node's grains, 1 MiB, and refused
// every update from a relay of 25,000 nodes (DIVERGENCE 5.777). A relay
// puts at least one node in a part, so a part can be one node whose grains
// alone are near the bound, with the node before it: past 1 MiB.
func TestAPartAsLargeAsARelaySendsIsRead(t *testing.T) {
	s := &Server{Policy: allowEverything(t), AcceptRelays: true,
		RelaySubordinates: map[string][]string{"relay1.example": {"r1-*"}}}
	big := json.RawMessage(fmt.Sprintf(`{"pad":%q}`, strings.Repeat("x", transport.RelayUpdatePart-50)))
	u := transport.RelayUpdate{Reset: true, Subordinates: []transport.Subordinate{
		{NodeID: "r1-00001.simfleet", Grains: json.RawMessage(`{"os":"Ubuntu"}`)},
		{NodeID: "r1-00002.simfleet", Grains: big},
	}}
	if body, _ := json.Marshal(u); len(body) <= transport.MaxGrainsPayload {
		t.Fatalf("the part is %d bytes, not past the old bound", len(body))
	}
	rec := postRelayChange(t, s, "relay1.example", u)
	if rec.Code != http.StatusOK {
		t.Fatalf("a part of a node with large grains answered %d: %s", rec.Code, rec.Body)
	}
}

// Through the handler: a second part adds to the first. Each update
// replaced the relay's list, so a relay's later parts would each have
// erased the one before.
func TestASecondPartAddsToTheFirst(t *testing.T) {
	s := &Server{Policy: allowEverything(t), AcceptRelays: true,
		RelaySubordinates: map[string][]string{"relay1.example": {"web*"}}}
	s.fleet().attach("relay1.example", nowForTest())
	for _, u := range []transport.RelayUpdate{
		{Reset: true, Subordinates: []transport.Subordinate{{NodeID: "web1.example"}}},
		{Subordinates: []transport.Subordinate{{NodeID: "web2.example"}}},
	} {
		if rec := postRelayChange(t, s, "relay1.example", u); rec.Code != http.StatusOK {
			t.Fatalf("a part answered %d: %s", rec.Code, rec.Body)
		}
	}
	if got := relayedBy(s.fleet(), "relay1.example"); got != "web1.example,web2.example" {
		t.Errorf("after two parts the relay has %q", got)
	}
}

// **A relay that names no node when it subscribes keeps the part that
// came first.** The relay's first part can arrive before its subscribe
// request, and waits for the stream; replacing the relay's list with the
// request's empty one threw it away, and the relay, told the part was
// taken, would never send it again.
func TestAnEmptySubscribeKeepsThePartThatCameFirst(t *testing.T) {
	s := &Server{Policy: allowEverything(t), AcceptRelays: true,
		RelaySubordinates: map[string][]string{"relay1.example": {"web*"}}}
	rec := postRelayChange(t, s, "relay1.example", transport.RelayUpdate{Reset: true,
		Subordinates: []transport.Subordinate{{NodeID: "web1.example"}}})
	if rec.Code != http.StatusOK {
		t.Fatalf("the first part answered %d: %s", rec.Code, rec.Body)
	}
	if _, err := s.acceptRelay("relay1.example", transport.SubscribeRequest{NodeID: "relay1.example", Relay: true}); err != nil {
		t.Fatal(err)
	}
	s.fleet().attach("relay1.example", nowForTest())
	if via, ok := s.fleet().RelayFor("web1.example"); !ok || via != "relay1.example" {
		t.Error("the node of the part that came before the subscribe was lost")
	}
}
