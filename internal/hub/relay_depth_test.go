package hub

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/transport"
)

// A hub that sits behind relays counts them itself, rather than take the
// connecting relay's word for how deep it is.
//
// The word was always 0: nothing could tell a relay what to put there, so
// every relay subscribed at depth 0, and relay_max_depth would have taken
// a third tier as readily as a second (DIVERGENCE 5.780).
func TestAHubBehindRelaysCountsThemWhateverTheRelaySays(t *testing.T) {
	cases := []struct {
		behind, claimed, want int
		refused               bool
	}{
		{behind: 0, claimed: 0, want: 0},
		{behind: 1, claimed: 0, want: 1},
		{behind: 0, claimed: 1, want: 1},
		{behind: 2, claimed: 0, refused: true},
	}
	for _, c := range cases {
		s := &Server{AcceptRelays: true, Policy: allowEverything(t)}
		s.SetBehindRelays(c.behind)
		got, err := s.acceptRelay("relay1.example", transport.SubscribeRequest{Relay: true, Depth: c.claimed})
		if c.refused {
			if err == nil {
				t.Errorf("behind %d, claiming %d: a relay %d deep was accepted under a limit of %d",
					c.behind, c.claimed, c.behind+1, transport.MaxRelayDepth)
			} else if !strings.Contains(err.Error(), "3 relays deep") {
				t.Errorf("behind %d: the refusal does not say how deep: %v", c.behind, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("behind %d, claiming %d: %v", c.behind, c.claimed, err)
			continue
		}
		if got != c.want {
			t.Errorf("behind %d, claiming %d: the relay is %d behind; want %d", c.behind, c.claimed, got, c.want)
		}
	}
}

// A relay's own hub does not know where it sits until its upstream has
// said, and it refuses a relay rather than guess.
func TestAHubThatDoesNotKnowItsDepthRefusesARelay(t *testing.T) {
	s := &Server{AcceptRelays: true, Policy: allowEverything(t)}
	s.SetBehindRelays(BehindUnknown)
	_, err := s.acceptRelay("relay1.example", transport.SubscribeRequest{Relay: true})
	if err == nil {
		t.Fatal("a relay was accepted by a hub that does not know how deep it is")
	}
	if !strings.Contains(err.Error(), "upstream") {
		t.Errorf("the refusal does not say what it waits for: %v", err)
	}
}

// The first thing on a relay's stream tells it how deep it is, and
// nothing of the kind goes to an ordinary node.
func TestARelaysStreamOpensWithItsDepth(t *testing.T) {
	// Pings soon, so an ordinary node's first message comes quickly; a
	// relay's depth is written before the first of them.
	s := &Server{AcceptRelays: true, Policy: allowEverything(t), PingInterval: 20 * time.Millisecond}
	s.SetBehindRelays(1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.subscribe(w, r, r.Header.Get("X-Test-Node"))
	}))
	t.Cleanup(srv.Close)

	first := func(nodeID string, req transport.SubscribeRequest) transport.Message {
		t.Helper()
		ctx, stop := context.WithCancel(context.Background())
		defer stop()
		body, _ := json.Marshal(req)
		hreq, _ := http.NewRequestWithContext(ctx, "POST", srv.URL, bytes.NewReader(body))
		hreq.Header.Set("X-Test-Node", nodeID)
		resp, err := http.DefaultClient.Do(hreq)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s was refused: %s", nodeID, resp.Status)
		}
		line, err := bufio.NewReader(resp.Body).ReadBytes('\n')
		if err != nil {
			t.Fatal(err)
		}
		var msg transport.Message
		if err := json.Unmarshal(line, &msg); err != nil {
			t.Fatal(err)
		}
		return msg
	}

	got := first("relay1.example", transport.SubscribeRequest{Relay: true})
	if got.T != transport.MsgRelayDepth || got.Depth != 1 {
		t.Errorf("a relay behind one other was first sent %+v; want a %s message saying 1", got, transport.MsgRelayDepth)
	}
	if got := first("web1.example", transport.SubscribeRequest{}); got.T == transport.MsgRelayDepth {
		t.Error("an ordinary node was told a relay depth")
	}
}
