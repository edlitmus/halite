package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/transport"
)

// **`event listen` resumes where it was when the hub restarts** (issue
// 999, DIVERGENCE 5.815). The stub cuts each stream after what it has to
// say and is away for one request in between.
func TestEventListenResumesAfterAHubRestart(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var asked []string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.URL.Query().Get("from"))
		switch len(asked) {
		case 1: // nothing to say before it goes
			w.Header().Set(transport.HeaderEventStart, "00000001:100")
		case 2, 4:
			w.WriteHeader(http.StatusServiceUnavailable)
		case 3:
			fmt.Fprintln(w, `{"tag":"halostat/error/one","_offset":"00000001:200"}`)
		default:
			fmt.Fprintln(w, `{"tag":"halostat/error/two","_offset":"00000001:300"}`)
			cancel()
		}
	}))
	t.Cleanup(server.Close)

	every := listenRetryEvery
	listenRetryEvery = time.Millisecond
	t.Cleanup(func() { listenRetryEvery = every })

	client := &transport.Client{
		HubURL:     server.URL,
		CAs:        transport.Roots{server.Certificate()},
		ServerName: "127.0.0.1",
	}
	events := 0
	err := followEvents(ctx, client, nil, "latest", 10, func(json.RawMessage) error {
		events++
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"latest", "00000001:100", "00000001:100", "00000001:200", "00000001:200"}
	if !slices.Equal(asked, want) {
		t.Errorf("asked from %q, want %q", asked, want)
	}
	if events == 0 {
		t.Error("no event reached the listener")
	}
}
