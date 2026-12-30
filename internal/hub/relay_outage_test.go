package hub

import (
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/eventbus"
	"github.com/halostat/halostat/internal/job"
	"github.com/halostat/halostat/internal/keystore"
	"github.com/halostat/halostat/internal/transport"
)

// outageServer is a hub with one directly accepted node and one relay with
// two nodes behind it, whose stream then ends.
func outageServer(t *testing.T) *Server {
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
	s := &Server{Authority: &keystore.Authority{Store: store}}
	st := s.fleet().attach("relay1.example", nowForTest())
	s.fleet().Relay("relay1.example", []string{"web1.example", "web2.example"})
	s.fleet().detach(st)
	s.fleet().dropRelay("relay1.example")
	return s
}

// A job sent while a relay is down matches the nodes behind it and reports
// them absent, as it does a node connected directly that has gone.
//
// On AWS, with 100,000 nodes behind two relay tiers, a ping sent while a leaf
// relay of 25,000 restarted reported "75,000 matched, 0 absent": the
// upstream forgot a relay's routes when its stream ended, and a node it had
// forgotten was neither matched nor absent, so nothing said that a quarter of
// the estate had missed the job (DIVERGENCE 5.808). A node connected
// directly keeps its accepted key while it is away, and is counted absent.
func TestADownRelaysNodesAreMatchedAndAbsent(t *testing.T) {
	s := outageServer(t)

	ids, err := s.targetableNodes()
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"db1.example", "web1.example", "web2.example"}
	if !reflect.DeepEqual(ids, want) {
		t.Errorf("targetable during the outage = %v, want %v", ids, want)
	}
	among, err := s.targetableAmong([]string{"web1.example", "nobody.example"})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(among, []string{"web1.example"}) {
		t.Errorf("a named node behind a down relay is not targetable: %v", among)
	}

	absent := s.fleet().Absent([]string{"web1.example", "web2.example"})
	if !reflect.DeepEqual(absent, []string{"web1.example", "web2.example"}) {
		t.Errorf("Absent during the outage = %v", absent)
	}
	// Remembered is not reachable: nothing counts them up, and nothing is
	// sent down a stream that is not there.
	if n := s.fleet().ConnectedCount(); n != 0 {
		t.Errorf("ConnectedCount = %d during the outage, want 0", n)
	}
	if _, ok := s.fleet().Connected()["web1.example"]; ok {
		t.Error("a node behind a down relay is listed as connected")
	}
	if _, ok := s.fleet().RelayFor("web1.example"); ok {
		t.Error("a down relay still routes")
	}
}

// When the relay comes back it says which nodes it has, and the ones it
// names are reachable again. One it does not name is still absent, not
// forgotten: a relay's reset is what it has now, not all it will have.
//
// This test said the opposite under 5.808, that a reset replaced what was
// remembered. On AWS that was the hole: a middle relay that restarted reset
// its list three seconds after coming back, before any of its leaf relays
// had, and the ping sent then matched 50,000 with none absent while 50,000
// were behind it (DIVERGENCE 5.808.2). The relay saying the node left is
// what ends it.
func TestARelayThatReturnsKeepsWhatItDoesNotNameAbsent(t *testing.T) {
	s := outageServer(t)
	s.fleet().attach("relay1.example", nowForTest())
	s.fleet().RelayChange("relay1.example", true, []string{"web1.example"}, nil, nil)

	ids, err := s.targetableNodes()
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"db1.example", "web1.example", "web2.example"}; !reflect.DeepEqual(ids, want) {
		t.Errorf("targetable after the relay returned = %v, want %v", ids, want)
	}
	absent := s.fleet().Absent([]string{"web1.example", "web2.example"})
	if !reflect.DeepEqual(absent, []string{"web2.example"}) {
		t.Errorf("after the relay returned naming web1 only, absent = %v, want [web2.example]", absent)
	}

	s.fleet().RelayChange("relay1.example", false, nil, nil, []string{"web2.example"})
	ids, err = s.targetableNodes()
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"db1.example", "web1.example"}; !reflect.DeepEqual(ids, want) {
		t.Errorf("targetable after the relay said web2 left = %v, want %v", ids, want)
	}
}

// **A relay that comes back with nothing yet keeps its nodes absent.** The
// lab's case exactly: the middle relay's stream ends, it restarts, and its
// first update is a reset naming none of the nodes behind its leaf relays,
// which have not reconnected to it yet (DIVERGENCE 5.808.2: `"joined":0`,
// then 50,000 matched and 0 absent).
func TestARelayThatResetsToNothingKeepsItsNodesAbsent(t *testing.T) {
	s := outageServer(t)
	s.fleet().attach("relay1.example", nowForTest())
	s.fleet().RelayChange("relay1.example", true, nil, nil, nil)

	ids, err := s.targetableNodes()
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"db1.example", "web1.example", "web2.example"}; !reflect.DeepEqual(ids, want) {
		t.Errorf("targetable after an empty reset = %v, want %v", ids, want)
	}
	if absent := s.fleet().Absent([]string{"web1.example", "web2.example"}); len(absent) != 2 {
		t.Errorf("after an empty reset absent = %v, want both", absent)
	}
	// And the same for a relay that was never down: what it held and a reset
	// does not name is absent, not gone.
	s.fleet().RelayChange("relay1.example", false, []string{"web1.example"}, nil, nil)
	s.fleet().RelayChange("relay1.example", true, nil, nil, nil)
	if absent := s.fleet().Absent([]string{"web1.example"}); len(absent) != 1 {
		t.Errorf("a reset from a live relay dropped a node it had held: absent = %v", absent)
	}
	if !s.fleet().Targetable("web1.example") {
		t.Error("a reset from a live relay made a node it had held untargetable")
	}
}

// **A live relay's absent nodes are matched and absent.** A leaf relay that
// stops is gone from its middle relay, which says so upstream. The middle
// relay said its 25,000 nodes had left, the upstream forgot them, and the
// pings matched 75,000 with none absent (DIVERGENCE 5.808.2). It now names
// them absent, and the upstream holds them for the middle relay, which is
// up.
func TestALiveRelaysAbsentNodesAreMatchedAndAbsent(t *testing.T) {
	store, err := keystore.Open(t.TempDir() + "/keys")
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{Policy: allowEverything(t), AcceptRelays: true,
		Authority:         &keystore.Authority{Store: store},
		RelaySubordinates: map[string][]string{"relay1.example": {"web*", "leaf*"}}}
	s.fleet().attach("relay1.example", nowForTest())
	post := func(u transport.RelayUpdate) {
		t.Helper()
		if rec := postRelayChange(t, s, "relay1.example", u); rec.Code != http.StatusOK {
			t.Fatalf("the update answered %d: %s", rec.Code, rec.Body)
		}
	}
	post(transport.RelayUpdate{Reset: true, Subordinates: []transport.Subordinate{
		{NodeID: "leaf1.example"}, {NodeID: "web1.example"}, {NodeID: "web2.example"},
	}})
	post(transport.RelayUpdate{Absent: []string{"leaf1.example", "web1.example", "web2.example"}})

	ids, err := s.targetableNodes()
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"leaf1.example", "web1.example", "web2.example"}; !reflect.DeepEqual(ids, want) {
		t.Errorf("targetable with the leaf gone = %v, want %v", ids, want)
	}
	if absent := s.fleet().Absent([]string{"web1.example", "web2.example"}); len(absent) != 2 {
		t.Errorf("absent with the leaf gone = %v, want both", absent)
	}
	if _, ok := s.fleet().RelayFor("web1.example"); ok {
		t.Error("an absent node still routes")
	}
	if n := s.fleet().ConnectedCount(); n != 1 {
		t.Errorf("ConnectedCount = %d, want 1 (the middle relay)", n)
	}

	// Back: reachable again.
	post(transport.RelayUpdate{Subordinates: []transport.Subordinate{{NodeID: "web1.example"}}})
	if absent := s.fleet().Absent([]string{"web1.example", "web2.example"}); !reflect.DeepEqual(absent, []string{"web2.example"}) {
		t.Errorf("after web1 came back, absent = %v, want [web2.example]", absent)
	}
}

// A relay may name absent only what it may claim, as it may name reachable
// only what it may claim: otherwise any relay could make a job report as
// missing a node that is not behind it at all. And a name that could not be
// a node's refuses the update.
func TestARelayMayNameAbsentOnlyWhatItMayClaim(t *testing.T) {
	s := &Server{Policy: allowEverything(t), AcceptRelays: true,
		RelaySubordinates: map[string][]string{"relay1.example": {"web*"}}}
	s.fleet().attach("relay1.example", nowForTest())
	rec := postRelayChange(t, s, "relay1.example", transport.RelayUpdate{Absent: []string{"web1.example", "db1.example"}})
	if rec.Code != http.StatusOK {
		t.Fatalf("the update answered %d: %s", rec.Code, rec.Body)
	}
	if !s.fleet().Targetable("web1.example") {
		t.Error("an absent node the relay may claim is not targetable")
	}
	if s.fleet().Targetable("db1.example") {
		t.Error("a relay made a node outside its relay_subordinates targetable by naming it absent")
	}
	for _, bad := range []string{"", "relay1.example", "web/1"} {
		rec := postRelayChange(t, s, "relay1.example", transport.RelayUpdate{Absent: []string{bad}})
		if rec.Code != http.StatusBadRequest {
			t.Errorf("an absent name %q answered %d, want 400", bad, rec.Code)
		}
	}
}

// Absent names that arrive before the relay's stream wait with its other
// names, and a later update decides which list a node is in.
func TestAbsentNamesThatArriveBeforeTheStreamWait(t *testing.T) {
	f := newFleet()
	f.RelayChange("relay1.example", true, []string{"a", "b"}, []string{"c"}, nil)
	f.RelayChange("relay1.example", false, []string{"c"}, []string{"a"}, nil)
	f.attach("relay1.example", nowForTest())
	if got := relayedBy(f, "relay1.example"); got != "b,c" {
		t.Errorf("after the stream attached the relay routes %q, want b,c", got)
	}
	if lost := f.Lost(); len(lost) != 1 || lost["a"] != "relay1.example" {
		t.Errorf("after the stream attached the absent nodes are %v, want a", lost)
	}
}

// A node that turns up behind another relay, or that the relay says has
// left, is not reported against the relay that went.
func TestARememberedNodeFollowsWhereItIsNow(t *testing.T) {
	s := outageServer(t)
	s.fleet().attach("relay2.example", nowForTest())
	s.fleet().RelayChange("relay2.example", false, []string{"web2.example"}, nil, nil)
	if absent := s.fleet().Absent([]string{"web2.example"}); absent != nil {
		t.Errorf("a node that moved to a live relay is absent: %v", absent)
	}
	s.fleet().RelayChange("relay2.example", false, nil, nil, []string{"web2.example"})
	ids, err := s.targetableNodes()
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(ids, "web2.example") {
		t.Errorf("a node its new relay said had left is still targetable: %v", ids)
	}
}

// A job queued for a node behind a down relay is delivered when the relay
// comes back and names the node, as one queued for a node connected
// directly is when its stream opens.
//
// Before the hub remembered a down relay's nodes no such job could be
// queued, since they did not match. Once they match and are absent, `queue`
// spools the job for them, and deliverQueued ran only for the node whose
// own stream opened: a relayed node has none here, so the job would have
// waited out its TTL and expired for a node that had been back all along.
func TestAJobQueuedDuringARelayOutageIsDeliveredWhenItReturns(t *testing.T) {
	jobs, err := job.OpenCache(t.TempDir() + "/jobs")
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{
		AcceptRelays:      true,
		Policy:            allowEverything(t),
		RelaySubordinates: map[string][]string{"relay1.example": {"web*"}},
		Jobs:              jobs,
	}
	now := time.Now()
	j := &job.Job{
		JID: job.NewID(now), Fun: "test.ping",
		Created: now, Expires: now.Add(time.Hour),
		Nodes: []string{"web1.example"}, State: job.Dispatched,
		Offline: job.Queue, Queued: []string{"web1.example"},
		Submitter: "node:relay1.example", Target: "web1.example",
	}
	if err := jobs.Put(j); err != nil {
		t.Fatal(err)
	}
	s.queued.add(j)

	st := s.fleet().attach("relay1.example", now)
	if rec := postRelayUpdate(t, s, "relay1.example"); rec.Code != http.StatusOK {
		t.Fatalf("the relay's update answered %d: %s", rec.Code, rec.Body)
	}
	select {
	case msg := <-st.out:
		if msg.Node != "web1.example" || msg.JID != string(j.JID) {
			t.Errorf("the relay was sent %s for %q, want %s for web1.example", msg.JID, msg.Node, j.JID)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the job queued for web1.example was not sent when its relay named it")
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		got, err := jobs.Get(j.JID)
		if err != nil {
			t.Fatal(err)
		}
		if !got.IsQueuedFor("web1.example") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the delivered job still lists web1.example as queued")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// The same when the relay names its nodes as its stream opens, which is
// how a relay of an older build does it and where an update that arrived
// before the stream is applied.
func TestAJobQueuedDuringARelayOutageIsDeliveredWhenItsStreamOpens(t *testing.T) {
	bus, err := eventbus.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { bus.Close() })
	jobs, err := job.OpenCache(t.TempDir() + "/jobs")
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{
		AcceptRelays:      true,
		Policy:            allowEverything(t),
		RelaySubordinates: map[string][]string{"relay1.example": {"web*"}},
		Events:            bus,
		Jobs:              jobs,
	}
	now := time.Now()
	j := &job.Job{
		JID: job.NewID(now), Fun: "test.ping",
		Created: now, Expires: now.Add(time.Hour),
		Nodes: []string{"web1.example"}, State: job.Dispatched,
		Offline: job.Queue, Queued: []string{"web1.example"},
		Submitter: "node:relay1.example", Target: "web1.example",
	}
	if err := jobs.Put(j); err != nil {
		t.Fatal(err)
	}
	s.queued.add(j)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.subscribe(w, r, r.Header.Get("X-Test-Node"))
	}))
	t.Cleanup(srv.Close)
	openSubscribe(t, srv.URL, "relay1.example", transport.SubscribeRequest{
		Relay:        true,
		Subordinates: []transport.Subordinate{{NodeID: "web1.example"}},
	})
	eventually(t, "the queued job's delivery to web1.example", func() bool {
		got, err := jobs.Get(j.JID)
		return err == nil && !got.IsQueuedFor("web1.example")
	})
}

// **A relay may file a return for a node it holds absent.** The relay spooled
// it while its upstream was away, and the node has disconnected from the
// relay since. The upstream accepted a return only for a node it routed, so
// it refused the oldest, and every return spooled behind it waited for the
// relay to reconnect: on loopback, 2,000 for as long as the relay stayed up
// (DIVERGENCE 5.808.6). Another relay still may not.
func TestARelayMayReturnForANodeItHoldsAbsent(t *testing.T) {
	s := outageServer(t) // relay1's web1 and web2 held absent
	if !s.relayMayReturn("relay1.example", "web1.example") {
		t.Error("relay1 may not file a return for a node held absent for it")
	}
	if s.relayMayReturn("relay2.example", "web1.example") {
		t.Error("relay2 may file a return for a node held absent for relay1")
	}
	if s.relayMayReturn("relay1.example", "db1.example") {
		t.Error("relay1 may file a return for a node connected directly")
	}
}
