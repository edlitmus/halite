package main

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/halostat/halostat/internal/job"
	"github.com/halostat/halostat/internal/relay"
	"github.com/halostat/halostat/internal/transport"
)

type failingHub struct {
	err error
	got int
}

func (h *failingHub) Return(context.Context, any) error {
	if h.err == nil {
		h.got++
	}
	return h.err
}

func spooling(t *testing.T) *node {
	t.Helper()
	n := nodeForEvidence(t, "")
	spool, err := relay.OpenSpool(t.TempDir(), 0)
	if err != nil {
		t.Fatal(err)
	}
	n.returnSpool = spool
	return n
}

func aReturn() *job.Return {
	return &job.Return{JID: "20261210T120000000001", NodeID: "web1.example",
		Fun: "test.ping", Success: true, Schema: job.ReturnSchema}
}

// The retries are about fifteen seconds, which this takes: a hub away for
// longer than that must still be told what ran.
func TestAReturnTheHubCannotTakeIsSentWhenItCan(t *testing.T) {
	n := spooling(t)
	hub := &failingHub{err: errors.New("connection refused")}
	n.sendReturn(context.Background(), hub, aReturn())
	n.sendSpooled(context.Background(), hub)
	if n.returnSpool.Count() != 1 {
		t.Fatalf("%d returns kept while the hub was away, want 1", n.returnSpool.Count())
	}

	hub.err = nil
	n.sendSpooled(context.Background(), hub)
	if hub.got != 1 || n.returnSpool.Count() != 0 {
		t.Errorf("%d delivered and %d still kept, want 1 and 0", hub.got, n.returnSpool.Count())
	}
}

func TestAReturnUnsentWhenTheNodeStopsIsKept(t *testing.T) {
	n := spooling(t)
	stopped, cancel := context.WithCancel(context.Background())
	cancel()
	n.sendReturn(stopped, &failingHub{err: context.Canceled}, aReturn())
	if n.returnSpool.Count() != 1 {
		t.Errorf("%d returns kept, want 1", n.returnSpool.Count())
	}
}

// A refusal is final, and one left in the spool would block the rest.
func TestAKeptReturnTheHubRefusesIsDropped(t *testing.T) {
	n := spooling(t)
	n.keepReturn(aReturn())
	n.sendSpooled(context.Background(), &failingHub{
		err: &transport.RefusedError{Path: transport.PathReturn, Status: http.StatusForbidden}})
	if n.returnSpool.Count() != 0 {
		t.Errorf("a refused return is still kept")
	}
}
