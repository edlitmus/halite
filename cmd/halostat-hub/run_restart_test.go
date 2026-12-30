package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/cli"
	"github.com/halostat/halostat/internal/transport"
)

// gatherAgainst runs gather against a hub that answers `outage` reads of
// the job with a 503, each after `refusalDelay`, before it answers
// properly. giveUp is how long gather may go without an answer.
func gatherAgainst(t *testing.T, outage int, refusalDelay, giveUp time.Duration) int {
	t.Helper()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if outage > 0 {
			outage--
			time.Sleep(refusalDelay)
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_ = json.NewEncoder(w).Encode(transport.JobStatus{
			JID: "1", State: "complete", Nodes: []string{"web1"},
			Returns: []json.RawMessage{json.RawMessage(`{"id":"web1","success":true,"return":true}`)},
		})
	}))
	t.Cleanup(server.Close)

	every, was := gatherEvery, gatherGiveUpAfter
	gatherEvery, gatherGiveUpAfter = time.Millisecond, giveUp
	t.Cleanup(func() { gatherEvery, gatherGiveUpAfter = every, was })

	client := &transport.Client{
		HubURL:     server.URL,
		CAs:        transport.Roots{server.Certificate()},
		ServerName: "127.0.0.1",
		Timeout:    10 * time.Second,
	}
	sub := &transport.SubmitResponse{JID: "1", Nodes: []string{"web1"}}
	return gather(client, sub, 10*time.Second, &cli.Args{})
}

// The give-up is generous and the refusals are slow on purpose. The outage
// is three reads, not a length of time, so a test that bounds it by a short
// give-up measures the CI machine's scheduler rather than gather: the
// windows-2022 leg overran the old 200ms bound three times, and 96 busy
// loops reproduce it on FreeBSD at 2 in 300. A hub that takes 100ms to
// refuse each read outlasts that bound every time.
func TestRunWaitsOutAHubRestart(t *testing.T) {
	if code := gatherAgainst(t, 3, 100*time.Millisecond, time.Minute); code != 0 {
		t.Errorf("a run whose hub came back exited %d", code)
	}
}

// Short on purpose: nothing here can make it exit 3 later than it should,
// only sooner, and it is the test that must not take a minute.
func TestRunWhoseHubStaysGoneExitsAsUnanswered(t *testing.T) {
	if code := gatherAgainst(t, 1<<20, 0, 200*time.Millisecond); code != 3 {
		t.Errorf("a run whose hub stayed gone exited %d, want 3", code)
	}
}
