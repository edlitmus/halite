package main

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/cli"
	"github.com/halostat/halostat/internal/job"
	"github.com/halostat/halostat/internal/transport"
)

// freezingRelay sits between a node and a real hub and can make every
// connection it already carries silently dead: still open at both ends,
// still accepting bytes, delivering none. That is a wedged hub or a
// middlebox that stopped forwarding, and it is what 5.768's fallback was
// written for and had never met outside a unit test (issue 1055). A
// connection opened after freeze is relayed normally.
type freezingRelay struct {
	ln     net.Listener
	target string

	mu     sync.Mutex
	pairs  []*relayPair
	closed bool
}

type relayPair struct {
	frozen atomic.Bool
	conns  [2]net.Conn
}

func newFreezingRelay(t *testing.T, target string) *freezingRelay {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &freezingRelay{ln: ln, target: target}
	go r.serve()
	t.Cleanup(r.close)
	return r
}

func (r *freezingRelay) addr() string { return r.ln.Addr().String() }

func (r *freezingRelay) serve() {
	for {
		in, err := r.ln.Accept()
		if err != nil {
			return
		}
		out, err := net.Dial("tcp", r.target)
		if err != nil {
			in.Close()
			continue
		}
		p := &relayPair{conns: [2]net.Conn{in, out}}
		r.mu.Lock()
		if r.closed {
			r.mu.Unlock()
			in.Close()
			out.Close()
			return
		}
		r.pairs = append(r.pairs, p)
		r.mu.Unlock()
		go p.pump(in, out)
		go p.pump(out, in)
	}
}

// pump copies src to dst until the pair is frozen, and from then on reads
// and drops, so that the sender's writes succeed and nothing arrives.
func (p *relayPair) pump(src, dst net.Conn) {
	buf := make([]byte, 32<<10)
	for {
		n, err := src.Read(buf)
		if n > 0 && !p.frozen.Load() {
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

// freeze makes every connection carried so far silently dead.
func (r *freezingRelay) freeze() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, p := range r.pairs {
		p.frozen.Store(true)
	}
	return len(r.pairs)
}

func (r *freezingRelay) close() {
	r.mu.Lock()
	r.closed = true
	pairs := r.pairs
	r.mu.Unlock()
	r.ln.Close()
	for _, p := range pairs {
		p.conns[0].Close()
		p.conns[1].Close()
	}
}

// openStreamThrough opens n's subscribe stream to the lab hub through the
// relay and records it as postReturns does, and returns the stream's
// client and a channel that closes when SubscribeOpened returns.
func openStreamThrough(t *testing.T, ctx context.Context, wg *sync.WaitGroup, n *node, args *cli.Args) (*transport.Client, <-chan error) {
	t.Helper()
	stream, _ := n.hubClient(args)
	// The return timeout, shortened from 30 s so the test does not wait
	// it out; the rule under test is the same at any length.
	stream.Timeout = 2 * time.Second
	open := make(chan struct{})
	ended := make(chan error, 1)
	wg.Add(1)
	go func() {
		defer wg.Done()
		err := stream.SubscribeOpened(ctx, transport.SubscribeRequest{NodeID: "web1.example", Grains: json.RawMessage(`{}`)},
			func() { n.streams.opened(n, stream); close(open) },
			func(transport.Message) error { return nil })
		n.streams.ended()
		ended <- err
	}()
	select {
	case <-open:
	case <-time.After(10 * time.Second):
		t.Fatal("the stream did not open")
	}
	return stream, ended
}

// A return posted on a stream that has gone silently dead reaches the hub
// on a separate connection, after one request's timeout, and the stream's
// connection is given up on for the rest of that stream (DIVERGENCE
// 5.768). Before this, only unit tests with a fake poster showed it.
func TestAReturnOnASilentlyDeadStreamGoesOnASeparateConnection(t *testing.T) {
	l := newAnchorLab(t, "web1.example")
	relay := newFreezingRelay(t, l.addr)
	n := nodeForEvidence(t, "")
	n.streams = &streamReturns{}
	// The relay's address, with the hub's name in its certificate: the
	// node checks the hub by IP, and both are 127.0.0.1.
	args, err := cli.Parse([]string{"--hub", relay.addr(), "--pki-dir", l.pkiDir})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	t.Cleanup(func() { cancel(); wg.Wait() })
	openStreamThrough(t, ctx, &wg, n, args)

	// Taken now, because the node ends a silent stream itself after three
	// seconds of silence (5.869), well after the first return comes back;
	// what is asked is what this stream's record says.
	ls := n.streams.live.Load()
	if frozen := relay.freeze(); frozen != 1 {
		t.Fatalf("%d connections frozen, want the stream's one", frozen)
	}

	returns := make(chan *job.Return)
	wg.Add(1)
	go func() { defer wg.Done(); n.postReturns(ctx, args, returns) }()
	start := time.Now()
	for i, jid := range []string{"20261217T000000000001", "20261217T000000000002"} {
		select {
		case returns <- &job.Return{JID: job.ID(jid), NodeID: "web1.example", Fun: "test.ping", Success: true, Schema: job.ReturnSchema}:
		case <-time.After(30 * time.Second):
			t.Fatalf("return %d was not taken in 30 s", i+1)
		}
	}
	// The second send is taken only once the first has been answered, by
	// the hub on a connection that works.
	took := time.Since(start)

	if !ls.first.GivenUp() {
		t.Error("the stream's connection was not given up on after a post on it timed out")
	}
	if got := l.accepted.Load(); got != 2 {
		t.Errorf("the hub accepted %d connections, want 2: the frozen stream's and the separate one", got)
	}
	if took > 10*time.Second {
		t.Errorf("the first return took %v to be answered; one 2 s timeout was the bound", took)
	}
	t.Logf("first return answered %v after the stream went silent", took.Round(time.Millisecond))
}

// A node notices that its stream has gone silently dead, and so can
// reconnect, within a bound set by the hub's pings.
//
// The hub pings an idle stream (hub_alive_interval, here 1 s) "so that a
// node can tell a quiet hub from a dead one", and the setting's
// documentation says that is what detects a connection that stopped
// carrying traffic without closing. Nothing on the node reads the pings
// for that: the stream's read has no deadline, so a dead stream that never
// closes holds the node off every job until TCP itself gives up.
func TestANodeNoticesASilentlyDeadStream(t *testing.T) {
	l := newAnchorLab(t, "web1.example")
	relay := newFreezingRelay(t, l.addr)
	n := nodeForEvidence(t, "")
	n.streams = &streamReturns{}
	args, err := cli.Parse([]string{"--hub", relay.addr(), "--pki-dir", l.pkiDir})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	t.Cleanup(func() { cancel(); wg.Wait() })
	_, ended := openStreamThrough(t, ctx, &wg, n, args)

	// A quiet stream that still carries the hub's pings is healthy, and
	// stays open past the silence limit (5 s, MinStreamSilence).
	select {
	case err := <-ended:
		t.Fatalf("a healthy, idle stream ended: %v", err)
	case <-time.After(7 * time.Second):
	}

	relay.freeze()
	start := time.Now()
	const bound = 20 * time.Second // twenty of the lab hub's pings
	select {
	case err := <-ended:
		took := time.Since(start)
		if !errors.Is(err, transport.ErrStreamSilent) {
			t.Fatalf("the stream ended after %v with %v, want ErrStreamSilent", took, err)
		}
		// MinStreamSilence (5 s), counted from the last line before the
		// freeze, so at most 5 s and a little after it.
		if took > 7*time.Second {
			t.Errorf("the node took %v to notice; 5 s of silence is the limit", took)
		}
		t.Logf("the node noticed after %v: %v", took.Round(time.Millisecond), err)
	case <-time.After(bound):
		t.Fatalf("%v after the stream went silent the node was still reading it; the hub pings every 1 s", bound)
	}
}
