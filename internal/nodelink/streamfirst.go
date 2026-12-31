package nodelink

import (
	"context"
	"errors"
	"sync/atomic"

	"github.com/halostat/halostat/internal/transport"
)

// StreamFirst posts returns on a node's subscribe stream's own client, and
// on a separate one once a post there has failed for a reason the hub did
// not give.
//
// A node used to file every return on a second connection of its own
// (5.641), and at 20,000 nodes that second connection was most of what a
// job cost the hub: a TLS handshake per node on the first job -- about
// 1.9 s of a 20,000-node job's time, and half its CPU -- and, kept open
// afterwards, about 1.9 GB of the hub's memory in HTTP/2 and TLS state and
// goroutine stacks (DIVERGENCE 5.279, the run of 2026-11-30). The stream's
// client already holds an authenticated HTTP/2 connection to the hub, and a
// return posted through it is one more HTTP/2 stream on that connection.
//
// 5.641 did not do this, for a reason that still holds: a stream that has
// stopped answering without closing -- a half-open connection, a hub that
// is wedged -- would take the returns with it until the stream reconnects,
// and nothing on the node notices that sooner than a request timing out.
// So the stream's client is tried first, and the first post on it that
// fails without the hub having answered moves this return, and every later
// one of this stream, to Fallback: the separate client, as before. That
// costs at most one request's timeout (30 s) for each stream that dies
// silently, rather than every return until a reconnect.
//
// An answer from the hub -- a refusal, an overload, a server error -- says
// the connection works, so it is returned as it is, for PostReturn to
// retry or give up on, and the stream's client is kept.
//
// One StreamFirst is for the life of one stream: a node makes a new one
// when its stream reconnects, which is when a new connection might work.
// Safe for concurrent use.
type StreamFirst struct {
	Stream   Poster
	Fallback Poster
	// Failed, if set, is called once, with the error, when the stream's
	// client is given up on.
	Failed func(error)

	given atomic.Bool
}

// Return posts ret on the stream's client, or on Fallback once that has
// failed.
func (s *StreamFirst) Return(ctx context.Context, ret any) error {
	if s.Stream != nil && !s.given.Load() {
		err := s.Stream.Return(ctx, ret)
		if err == nil || ctx.Err() != nil || hubAnswered(err) {
			return err
		}
		if s.given.CompareAndSwap(false, true) && s.Failed != nil {
			s.Failed(err)
		}
	}
	return s.Fallback.Return(ctx, ret)
}

// GivenUp reports whether the stream's client has been given up on.
func (s *StreamFirst) GivenUp() bool { return s.given.Load() }

// PosterFunc is a function used as a Poster.
type PosterFunc func(ctx context.Context, ret any) error

// Return calls f.
func (f PosterFunc) Return(ctx context.Context, ret any) error { return f(ctx, ret) }

// hubAnswered reports whether err is the hub's answer rather than the
// connection's failure: any status the hub sent, whether PostReturn would
// retry it or not.
func hubAnswered(err error) bool {
	var refused *transport.RefusedError
	var status *transport.StatusError
	return errors.As(err, &refused) || errors.As(err, &status)
}
