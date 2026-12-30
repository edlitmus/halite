package main

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/cli"
	"github.com/halostat/halostat/internal/job"
	"github.com/halostat/halostat/internal/pki"
	"github.com/halostat/halostat/internal/transport"
)

// A node posts its returns on one connection to the hub, and opens a new
// one only when what it reads from disk has changed.
//
// postReturns built a new client for each return, and so a new
// connection, which nothing closed: the hub held it, idle, for 90 s.
// simfleet copied the node, and on a dedicated hub with 5,000 simulated
// nodes two jobs left 10,000 of them open beside the 5,000 streams
// (DIVERGENCE 5.279, step 1). Counted here at the hub's listener, which
// is the hub's side of it, against a real hub.
func TestReturnsShareOneConnectionUntilTheCertificateChanges(t *testing.T) {
	l := newAnchorLab(t, "web1.example")
	n := nodeForEvidence(t, "")
	args, err := cli.Parse([]string{"--hub", l.addr, "--pki-dir", l.pkiDir})
	if err != nil {
		t.Fatal(err)
	}
	returns := make(chan *job.Return)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); n.postReturns(ctx, args, returns) }()
	t.Cleanup(func() { cancel(); <-done })

	// Each send is taken only once the previous return has been posted:
	// the channel is unbuffered and postReturns posts in its own loop.
	// So after the last send every return before it has been answered.
	// The hub refuses each, final, because it never sent these jobs;
	// what is counted is the connection, which a refusal does not end.
	seq := 0
	post := func(count int) {
		t.Helper()
		for range count {
			seq++
			select {
			case returns <- &job.Return{JID: job.ID(fmt.Sprintf("20261110T0000000000%02d", seq)),
				NodeID: "web1.example", Fun: "test.ping", Success: true, Schema: job.ReturnSchema}:
			case <-time.After(30 * time.Second):
				t.Fatalf("return %d was not taken in 30 s", seq)
			}
		}
	}

	post(20)
	if got := l.accepted.Load(); got != 1 {
		t.Fatalf("20 returns opened %d connections to the hub, want 1", got)
	}

	// A new certificate where the node reads it, issued for the key it
	// has: what changes is the certificate presented, and the next
	// return must present it, which takes a new connection.
	files := pki.RoleFiles(l.pkiDir, pki.RoleNode)
	key, err := files.ReadKey(pki.NodeKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	csrDER, err := pki.NewNodeCSR(key, "web1.example")
	if err != nil {
		t.Fatal(err)
	}
	csr, err := pki.DecodeCSR(pki.EncodeCSR(csrDER))
	if err != nil {
		t.Fatal(err)
	}
	der, err := l.ca.IssueNode(csr, "web1.example", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := files.WriteCert(pki.NodeCertFile, der); err != nil {
		t.Fatal(err)
	}
	post(5)
	if got := l.accepted.Load(); got != 2 {
		t.Fatalf("after a renewal, %d connections in all, want 2: one for the old certificate and one for the new", got)
	}
}

// With the subscribe stream open, returns go on its own connection: the
// stream and twenty returns are one connection to the hub, where before
// they were two (DIVERGENCE 5.768). After a renewal the stream's client no
// longer matches what the node reads, so the next returns go on a second
// connection with the new certificate, as they did, while the stream stays
// where it is until it reconnects.
func TestReturnsGoOnTheStreamsOwnConnection(t *testing.T) {
	l := newAnchorLab(t, "web1.example")
	n := nodeForEvidence(t, "")
	n.streams = &streamReturns{}
	args, err := cli.Parse([]string{"--hub", l.addr, "--pki-dir", l.pkiDir})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	t.Cleanup(func() { cancel(); wg.Wait() })

	stream, _ := n.hubClient(args)
	open := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = stream.SubscribeOpened(ctx, transport.SubscribeRequest{NodeID: "web1.example", Grains: json.RawMessage(`{}`)},
			func() { n.streams.opened(n, stream); close(open) },
			func(transport.Message) error { return nil })
		n.streams.ended()
	}()
	select {
	case <-open:
	case <-time.After(10 * time.Second):
		t.Fatal("the stream did not open")
	}

	returns := make(chan *job.Return)
	wg.Add(1)
	go func() { defer wg.Done(); n.postReturns(ctx, args, returns) }()
	seq := 0
	post := func(count int) {
		t.Helper()
		for range count {
			seq++
			select {
			case returns <- &job.Return{JID: job.ID(fmt.Sprintf("20261130T0000000000%02d", seq)),
				NodeID: "web1.example", Fun: "test.ping", Success: true, Schema: job.ReturnSchema}:
			case <-time.After(30 * time.Second):
				t.Fatalf("return %d was not taken in 30 s", seq)
			}
		}
	}
	// One more send than is counted, so that the twentieth has been posted
	// (a send is taken only once the one before it has been answered).
	post(21)
	if got := l.accepted.Load(); got != 1 {
		t.Fatalf("the stream and 20 returns opened %d connections to the hub, want 1", got)
	}
	if ls := n.streams.live.Load(); ls == nil || ls.first.GivenUp() {
		t.Fatalf("the stream's client was given up on, or the stream is not live")
	}

	// A renewal: a new certificate where the node reads it.
	files := pki.RoleFiles(l.pkiDir, pki.RoleNode)
	key, err := files.ReadKey(pki.NodeKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	csrDER, err := pki.NewNodeCSR(key, "web1.example")
	if err != nil {
		t.Fatal(err)
	}
	csr, err := pki.DecodeCSR(pki.EncodeCSR(csrDER))
	if err != nil {
		t.Fatal(err)
	}
	der, err := l.ca.IssueNode(csr, "web1.example", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := files.WriteCert(pki.NodeCertFile, der); err != nil {
		t.Fatal(err)
	}
	post(5)
	if got := l.accepted.Load(); got != 2 {
		t.Fatalf("after a renewal, %d connections in all, want 2: the stream's and one with the new certificate", got)
	}
}
