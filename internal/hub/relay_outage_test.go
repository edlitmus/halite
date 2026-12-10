package hub

import (
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/edlitmus/halite/internal/eventbus"
	"github.com/edlitmus/halite/internal/job"
	"github.com/edlitmus/halite/internal/keystore"
	"github.com/edlitmus/halite/internal/transport"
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

// When the relay comes back it says which nodes it has, and that is the
// list: a node it no longer names stops being targetable, and the ones it
// names are reachable again.
func TestARelayThatReturnsReplacesWhatWasRemembered(t *testing.T) {
	s := outageServer(t)
	s.fleet().attach("relay1.example", nowForTest())
	s.fleet().RelayChange("relay1.example", true, []string{"web1.example"}, nil)

	ids, err := s.targetableNodes()
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"db1.example", "web1.example"}; !reflect.DeepEqual(ids, want) {
		t.Errorf("targetable after the relay returned = %v, want %v", ids, want)
	}
	if absent := s.fleet().Absent([]string{"web1.example"}); absent != nil {
		t.Errorf("a node the returned relay names is absent: %v", absent)
	}
}

// A node that turns up behind another relay, or that the relay says has
// left, is not reported against the relay that went.
func TestARememberedNodeFollowsWhereItIsNow(t *testing.T) {
	s := outageServer(t)
	s.fleet().attach("relay2.example", nowForTest())
	s.fleet().RelayChange("relay2.example", false, []string{"web2.example"}, nil)
	if absent := s.fleet().Absent([]string{"web2.example"}); absent != nil {
		t.Errorf("a node that moved to a live relay is absent: %v", absent)
	}
	s.fleet().RelayChange("relay2.example", false, nil, []string{"web2.example"})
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
