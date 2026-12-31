package nodelink

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/halostat/halostat/internal/transport"
)

// countingPoster answers each Return with the next error in errs (nil when they
// run out), and counts its calls.
type countingPoster struct {
	errs  []error
	calls atomic.Int64
}

func (p *countingPoster) Return(context.Context, any) error {
	n := p.calls.Add(1)
	if int(n) <= len(p.errs) {
		return p.errs[n-1]
	}
	return nil
}

// While the stream's client works, every return goes on it, and the
// separate client is never used: no second connection.
func TestReturnsGoOnTheStreamWhileItWorks(t *testing.T) {
	stream, fallback := &countingPoster{}, &countingPoster{}
	s := &StreamFirst{Stream: stream, Fallback: fallback}
	for i := 0; i < 5; i++ {
		if err := s.Return(context.Background(), i); err != nil {
			t.Fatal(err)
		}
	}
	if stream.calls.Load() != 5 || fallback.calls.Load() != 0 || s.GivenUp() {
		t.Errorf("stream %d, fallback %d, given up %v; want 5, 0, false",
			stream.calls.Load(), fallback.calls.Load(), s.GivenUp())
	}
}

// A post on the stream that fails without the hub answering -- the
// connection timed out or broke -- is posted again on the separate client
// at once, and so is every later return of this stream (5.641's concern: a
// stream that has stopped answering must not hold the returns until it
// reconnects).
func TestAStreamThatFailsSilentlyIsGivenUpForTheSeparateClient(t *testing.T) {
	broken := errors.New("context deadline exceeded")
	stream, fallback := &countingPoster{errs: []error{broken}}, &countingPoster{}
	var told error
	s := &StreamFirst{Stream: stream, Fallback: fallback, Failed: func(err error) { told = err }}
	if err := s.Return(context.Background(), 1); err != nil {
		t.Fatalf("the return was not posted on the separate client: %v", err)
	}
	if err := s.Return(context.Background(), 2); err != nil {
		t.Fatal(err)
	}
	if stream.calls.Load() != 1 || fallback.calls.Load() != 2 {
		t.Errorf("stream %d, fallback %d; want the stream tried once and the separate client twice",
			stream.calls.Load(), fallback.calls.Load())
	}
	if !s.GivenUp() || !errors.Is(told, broken) {
		t.Errorf("given up %v, told %v; want true and the stream's error", s.GivenUp(), told)
	}
}

// An answer from the hub says the connection works. A refusal, an
// overload and a server error each go back to PostReturn as they are, and
// the stream's client is kept.
func TestTheHubsAnswerKeepsTheStream(t *testing.T) {
	for _, answer := range []error{
		&transport.RefusedError{Path: transport.PathReturn, Status: 404, Msg: "no such job"},
		&transport.StatusError{Path: transport.PathReturn, Status: 503, Msg: "busy"},
		&transport.StatusError{Path: transport.PathReturn, Status: 429, Msg: "slow down"},
	} {
		stream, fallback := &countingPoster{errs: []error{answer}}, &countingPoster{}
		s := &StreamFirst{Stream: stream, Fallback: fallback}
		if err := s.Return(context.Background(), 1); err != answer {
			t.Errorf("%v: got %v, want the hub's answer back", answer, err)
		}
		if err := s.Return(context.Background(), 2); err != nil {
			t.Fatal(err)
		}
		if fallback.calls.Load() != 0 || s.GivenUp() {
			t.Errorf("%v: the separate client was used %d times and given up %v; want 0 and false",
				answer, fallback.calls.Load(), s.GivenUp())
		}
	}
}

// Through PostReturn, as the node uses it: a stream that has died costs
// one failed try, and the return is filed on that same call.
func TestPostReturnFilesOnTheSeparateClientWhenTheStreamHasDied(t *testing.T) {
	stream := &countingPoster{errs: []error{errors.New("http2: client connection lost")}}
	fallback := &countingPoster{}
	s := &StreamFirst{Stream: stream, Fallback: fallback}
	var failures int
	if err := PostReturn(context.Background(), s, 1, func(error) { failures++ }); err != nil {
		t.Fatal(err)
	}
	if failures != 0 || fallback.calls.Load() != 1 {
		t.Errorf("%d failed tries and %d posts on the separate client; want 0 and 1", failures, fallback.calls.Load())
	}
}
