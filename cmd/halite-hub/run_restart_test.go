package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/edlitmus/halite/internal/cli"
	"github.com/edlitmus/halite/internal/transport"
)

// gatherAgainst runs gather against a hub that answers `outage` reads of
// the job with a 503 before it answers properly.
func gatherAgainst(t *testing.T, outage int) int {
	t.Helper()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if outage > 0 {
			outage--
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_ = json.NewEncoder(w).Encode(transport.JobStatus{
			JID: "1", State: "complete", Nodes: []string{"web1"},
			Returns: []json.RawMessage{json.RawMessage(`{"id":"web1","success":true,"return":true}`)},
		})
	}))
	t.Cleanup(server.Close)

	every, giveUp := gatherEvery, gatherGiveUpAfter
	gatherEvery, gatherGiveUpAfter = time.Millisecond, 200*time.Millisecond
	t.Cleanup(func() { gatherEvery, gatherGiveUpAfter = every, giveUp })

	client := &transport.Client{
		HubURL:     server.URL,
		CAs:        transport.Roots{server.Certificate()},
		ServerName: "127.0.0.1",
		Timeout:    10 * time.Second,
	}
	sub := &transport.SubmitResponse{JID: "1", Nodes: []string{"web1"}}
	return gather(client, sub, 10*time.Second, &cli.Args{})
}

func TestRunWaitsOutAHubRestart(t *testing.T) {
	if code := gatherAgainst(t, 3); code != 0 {
		t.Errorf("a run whose hub came back exited %d", code)
	}
}

func TestRunWhoseHubStaysGoneExitsAsUnanswered(t *testing.T) {
	if code := gatherAgainst(t, 1<<20); code != 3 {
		t.Errorf("a run whose hub stayed gone exited %d, want 3", code)
	}
}
