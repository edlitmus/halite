package relay

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/keystore"
	"github.com/halostat/halostat/internal/transport"
)

// syncRelay is a relay whose fleet is n nodes rN-00001 ... with grains
// of about grainBytes each, and whose upstream records every update it is
// sent, failing the ones fail says to.
type syncRelay struct {
	*Relay
	nodes   map[string]time.Time
	absent  []string
	absErr  error
	sent    []transport.RelayUpdate
	fail    func(part int) bool
	grains  json.RawMessage
	started time.Time
}

func newSyncRelay(t *testing.T, n, grainBytes int) *syncRelay {
	t.Helper()
	sr := &syncRelay{Relay: relayForTest(t), nodes: map[string]time.Time{},
		started: time.Date(2026, 12, 2, 21, 29, 0, 0, time.UTC)}
	sr.grains = json.RawMessage(fmt.Sprintf(`{"os":"Ubuntu","pad":%q}`, strings.Repeat("x", grainBytes)))
	for i := 1; i <= n; i++ {
		sr.nodes[fmt.Sprintf("r1-%05d.simfleet", i)] = sr.started
	}
	sr.nodes[sr.opts.ID] = sr.started // the relay's own stream, never a subordinate
	sr.connectedFn = func() map[string]time.Time {
		out := make(map[string]time.Time, len(sr.nodes))
		for k, v := range sr.nodes {
			out[k] = v
		}
		return out
	}
	sr.absentFn = func() ([]string, error) { return sr.absent, sr.absErr }
	sr.subordinateFn = func(id string) transport.Subordinate {
		return transport.Subordinate{NodeID: id, Grains: sr.grains, Version: "0.1"}
	}
	sr.sendFn = func(_ context.Context, u transport.RelayUpdate) error {
		if sr.fail != nil && sr.fail(len(sr.sent)) {
			sr.fail = nil
			return errors.New("refused")
		}
		sr.sent = append(sr.sent, u)
		return nil
	}
	return sr
}

// told is every node the updates since `from` named as joined.
func (sr *syncRelay) told(from int) map[string]bool {
	out := map[string]bool{}
	for _, u := range sr.sent[from:] {
		for _, s := range u.Subordinates {
			out[s.NodeID] = true
		}
	}
	return out
}

// **25,000 nodes are told in parts, each under the bound, and every node
// is told.** A relay sent its whole fleet in one update, which the
// upstream read under 1 MiB: on AWS, 25,000 simulated nodes behind each of
// two relays were about 5 MB a relay, every update was refused, and every
// ping to them matched nothing (DIVERGENCE 5.777). Grains here are about
// the size of simfleet's. And no part names more nodes than the upstream
// can record inside the relay's timeout: on a Mac, 5,630 in one part took
// longer than 30 seconds.
func TestARelayTellsTwentyFiveThousandNodesInPartsUnderTheBound(t *testing.T) {
	sr := newSyncRelay(t, 25000, 150)
	if err := sr.sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(sr.sent) < 2 {
		t.Fatalf("25,000 nodes went in %d update(s); one is past the bound", len(sr.sent))
	}
	for i, u := range sr.sent {
		body, _ := json.Marshal(u)
		if len(body) > transport.MaxRelayUpdateBody {
			t.Errorf("part %d is %d bytes, past what the upstream reads (%d)", i+1, len(body), transport.MaxRelayUpdateBody)
		}
		if len(u.Subordinates) > transport.RelayUpdateNodes {
			t.Errorf("part %d names %d nodes, past %d", i+1, len(u.Subordinates), transport.RelayUpdateNodes)
		}
		if u.Reset != (i == 0) {
			t.Errorf("part %d has reset %v; only the first starts the list again", i+1, u.Reset)
		}
	}
	told := sr.told(0)
	if len(told) != 25000 || told[sr.opts.ID] {
		t.Errorf("the upstream was told of %d nodes (the relay itself: %v), want the 25,000", len(told), told[sr.opts.ID])
	}
	// And nothing more while nothing changes.
	n := len(sr.sent)
	if err := sr.sync(context.Background()); err != nil || len(sr.sent) != n {
		t.Errorf("an unchanged fleet sent %d more update(s), error %v", len(sr.sent)-n, err)
	}
}

// **A part the upstream refused is sent again, and only what it did not
// take.** The relay recorded the fleet as reported before sending it, so
// on AWS the three refused updates were never retried and the upstream
// stayed empty for the life of the run (DIVERGENCE 5.777).
func TestAPartTheUpstreamRefusedIsSentAgain(t *testing.T) {
	sr := newSyncRelay(t, 25000, 150)
	sr.fail = func(part int) bool { return part == 1 }
	if err := sr.sync(context.Background()); err == nil {
		t.Fatal("a refused part was not reported as a failure")
	}
	first := sr.told(0)
	n := len(sr.sent)
	if err := sr.sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	again := sr.told(n)
	for id := range again {
		if first[id] {
			t.Errorf("%s was acknowledged and sent again", id)
			break
		}
	}
	if len(first)+len(again) != 25000 {
		t.Errorf("%d nodes were acknowledged in all, want 25,000", len(first)+len(again))
	}
	if sr.sent[n].Reset {
		t.Error("the retry started the list again, though the reset was acknowledged")
	}
}

// A refused reset is a reset again: until the upstream has taken the
// first part, whatever it held from an earlier session is still there.
func TestARefusedResetIsSentAsAResetAgain(t *testing.T) {
	sr := newSyncRelay(t, 10, 10)
	sr.fail = func(part int) bool { return part == 0 }
	if err := sr.sync(context.Background()); err == nil {
		t.Fatal("a refused reset was not reported")
	}
	if err := sr.sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(sr.sent) != 1 || !sr.sent[0].Reset || len(sr.sent[0].Subordinates) != 10 {
		t.Errorf("after a refused reset the relay sent %+v, want one reset naming all 10", sr.sent)
	}
}

// After the reset, only the change: a node that left, a node that joined,
// and a node that reconnected, whose grains may have changed with it.
func TestOnlyTheChangeIsSentAfterTheReset(t *testing.T) {
	sr := newSyncRelay(t, 5, 10)
	if err := sr.sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	delete(sr.nodes, "r1-00002.simfleet")
	sr.nodes["r1-00006.simfleet"] = sr.started
	sr.nodes["r1-00003.simfleet"] = sr.started.Add(time.Minute)
	if err := sr.sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	u := sr.sent[len(sr.sent)-1]
	var joined []string
	for _, s := range u.Subordinates {
		joined = append(joined, s.NodeID)
	}
	if u.Reset || strings.Join(joined, ",") != "r1-00003.simfleet,r1-00006.simfleet" ||
		strings.Join(u.Left, ",") != "r1-00002.simfleet" {
		t.Errorf("the change was sent as reset %v, joined %v, left %v", u.Reset, joined, u.Left)
	}
}

// One node whose grains alone are near the bound still goes, in a part of
// its own, rather than holding up every node behind it.
func TestANodeWithLargeGrainsGoesInAPartOfItsOwn(t *testing.T) {
	sr := newSyncRelay(t, 3, transport.RelayUpdatePart-200)
	if err := sr.sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(sr.sent) != 3 {
		t.Fatalf("three nodes of about 1 MiB of grains went in %d part(s), want 3", len(sr.sent))
	}
	for i, u := range sr.sent {
		if body, _ := json.Marshal(u); len(body) > transport.MaxRelayUpdateBody {
			t.Errorf("part %d is %d bytes, past %d", i+1, len(body), transport.MaxRelayUpdateBody)
		}
	}
}

// **A node that disconnects is told absent, not left.** The relay said
// `left` for every node without a stream, and the upstream forgot it: on
// AWS a middle relay whose leaf relay of 25,000 had stopped said all 25,001
// had left, and pings matched 75,000 with none absent (DIVERGENCE 5.808.2).
// A node is now told absent while the relay still counts it, told left
// only when it does not, and told again when it is back.
func TestARelayTellsADisconnectedNodeAbsentNotLeft(t *testing.T) {
	sr := newSyncRelay(t, 3, 10)
	ctx := context.Background()
	if err := sr.sync(ctx); err != nil {
		t.Fatal(err)
	}

	delete(sr.nodes, "r1-00002.simfleet")
	sr.absent = []string{"r1-00002.simfleet"}
	n := len(sr.sent)
	if err := sr.sync(ctx); err != nil {
		t.Fatal(err)
	}
	if len(sr.sent) != n+1 {
		t.Fatalf("a node going sent %d update(s), want 1", len(sr.sent)-n)
	}
	if u := sr.sent[n]; fmt.Sprint(u.Absent) != "[r1-00002.simfleet]" || len(u.Left) != 0 {
		t.Errorf("a node that disconnected was sent as absent %v, left %v; want absent only", u.Absent, u.Left)
	}
	if err := sr.sync(ctx); err != nil || len(sr.sent) != n+1 {
		t.Errorf("an absent node was told again (%d updates), error %v", len(sr.sent)-n-1, err)
	}

	// Back, with a new stream: told as joined.
	sr.nodes["r1-00002.simfleet"] = sr.started.Add(time.Minute)
	sr.absent = nil
	n = len(sr.sent)
	if err := sr.sync(ctx); err != nil {
		t.Fatal(err)
	}
	if told := sr.told(n); !told["r1-00002.simfleet"] {
		t.Error("a node back from absent was not told as joined")
	}

	// Gone altogether, its key no longer accepted here: told as left.
	delete(sr.nodes, "r1-00003.simfleet")
	n = len(sr.sent)
	if err := sr.sync(ctx); err != nil {
		t.Fatal(err)
	}
	if u := sr.sent[n]; fmt.Sprint(u.Left) != "[r1-00003.simfleet]" || len(u.Absent) != 0 {
		t.Errorf("a node gone altogether was sent as left %v, absent %v; want left only", u.Left, u.Absent)
	}
}

// A session's reset names the absent nodes too, so an upstream that
// restarted, or forgot, learns them again from the relay.
func TestARelaysResetNamesItsAbsentNodes(t *testing.T) {
	sr := newSyncRelay(t, 2, 10)
	sr.absent = []string{"r1-00009.simfleet", sr.opts.ID, "r1-00001.simfleet"}
	if err := sr.sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	u := sr.sent[0]
	if !u.Reset || fmt.Sprint(u.Absent) != "[r1-00009.simfleet]" {
		t.Errorf("the reset named absent %v (reset %v); want only r1-00009, not the relay itself or a connected node",
			u.Absent, u.Reset)
	}
}

// **No sync without the absent nodes.** One that went ahead would send
// every node told absent before as left, and the upstream would forget
// them: the failure this exists to stop, made by an unreadable key store.
func TestARelayDoesNotSyncWithoutItsAbsentNodes(t *testing.T) {
	sr := newSyncRelay(t, 2, 10)
	sr.absent = []string{"r1-00009.simfleet"}
	if err := sr.sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	sr.absent, sr.absErr = nil, errors.New("the key store could not be read")
	n := len(sr.sent)
	if err := sr.sync(context.Background()); err == nil {
		t.Error("a sync that could not list the absent nodes reported success")
	}
	if len(sr.sent) != n {
		t.Errorf("a sync that could not list the absent nodes sent %d update(s)", len(sr.sent)-n)
	}
}

// The real lists, not absentFn's: a node whose key is accepted here and has
// no stream is absent; one with a stream, or the relay itself, is not.
func TestARelaysAbsentNodesAreItsAcceptedNodesWithNoStream(t *testing.T) {
	r := relayForTest(t)
	store, err := keystore.Open(t.TempDir() + "/keys")
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"web1.example", "web2.example", r.opts.ID} {
		if err := store.Put(&keystore.Record{NodeID: id, State: keystore.Accepted,
			Fingerprint: "aa", NotAfter: r.opts.now().Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
	}
	r.opts.Server.Authority = &keystore.Authority{Store: store}
	got, err := r.absentNodes(map[string]time.Time{"web1.example": r.opts.now()})
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(got) != "map[web2.example:true]" {
		t.Errorf("absent = %v, want web2.example only", got)
	}
}
