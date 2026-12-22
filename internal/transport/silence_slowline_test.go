package transport

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

// A job line that takes longer than the silence limit to arrive is not
// silence: its bytes are arriving the whole time, and the hub cannot ping
// in the middle of a line. The watchdog counted only whole lines, so a
// line near MaxSubscribeLine on a slow link -- or on a loaded machine,
// which is how it was found -- ended the stream part-way, and the node
// reconnected to be sent the same line again (DIVERGENCE 5.869.1).
//
// The hub here says it pings every millisecond, so the limit is
// MinStreamSilence, and sends one line in pieces spread over half as
// long again.
func TestALineStillArrivingIsNotSilence(t *testing.T) {
	blob := strings.Repeat("x", 64<<10)
	line, _ := json.Marshal(Message{T: MsgJob, Fun: "test.fits", Kwarg: map[string]any{"blob": blob}})
	final, _ := json.Marshal(Message{T: MsgPing, Final: true})
	const pieces = 15
	gap := MinStreamSilence * 3 / 2 / pieces

	mux := http.NewServeMux()
	mux.HandleFunc(PathSubscribe, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(HeaderPingInterval, "1ms")
		w.WriteHeader(http.StatusOK)
		flusher := w.(http.Flusher)
		flusher.Flush()
		size := len(line)/pieces + 1
		for start := 0; start < len(line); start += size {
			time.Sleep(gap)
			w.Write(line[start:min(start+size, len(line))])
			flusher.Flush()
		}
		w.Write([]byte("\n"))
		w.Write(append(final, '\n'))
		flusher.Flush()
	})
	f := newFixture(t, mux)
	pair, _ := f.enrolledPair(t, "web1.example")
	client := &Client{HubURL: f.url, CAs: Roots{f.ca.Cert}, Cert: &pair, Timeout: 30 * time.Second}
	t.Cleanup(client.CloseIdleConnections)

	got := 0
	err := client.Subscribe(context.Background(), SubscribeRequest{NodeID: "web1.example"}, func(msg Message) error {
		if msg.T == MsgJob {
			got = len(msg.Kwarg["blob"].(string))
		}
		return nil
	})
	if err != nil {
		t.Fatalf("the stream ended while a line was arriving: %v", err)
	}
	if got != len(blob) {
		t.Fatalf("the node got a blob of %d bytes, sent %d", got, len(blob))
	}
}

// The same, with the line written whole, as the hub writes it, and the
// link slow rather than the writer. The test above flushes each piece,
// so each is an HTTP/2 frame of its own, and it passed while a node
// still heard nothing of a line until its last byte: HTTP/2 hands the
// body a DATA frame only once all of it has arrived, and the node let
// the hub send frames as long as the line. Found on beastie, whose RACK
// TCP stack let a 1 MiB job line trickle over loopback (DIVERGENCE
// 5.869.2).
//
// The line is about 64 KiB and the link carries 1 KiB every 100ms, so
// the line takes some 6.5s against a limit of 5s, and a 16 KiB frame
// about 1.6s.
func TestALineArrivingOverASlowLinkIsNotSilence(t *testing.T) {
	blob := strings.Repeat("x", 64<<10)
	line, _ := json.Marshal(Message{T: MsgJob, Fun: "test.fits", Kwarg: map[string]any{"blob": blob}})
	final, _ := json.Marshal(Message{T: MsgPing, Final: true})

	mux := http.NewServeMux()
	mux.HandleFunc(PathSubscribe, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(HeaderPingInterval, "1ms")
		w.WriteHeader(http.StatusOK)
		w.Write(append(append(line, '\n'), append(final, '\n')...))
		w.(http.Flusher).Flush()
	})
	f := newFixtureOn(t, mux, func(ln net.Listener) net.Listener { return slowListener{ln} })
	pair, _ := f.enrolledPair(t, "web1.example")
	client := &Client{HubURL: f.url, CAs: Roots{f.ca.Cert}, Cert: &pair, Timeout: 30 * time.Second}
	t.Cleanup(client.CloseIdleConnections)

	got := 0
	began := time.Now()
	err := client.Subscribe(context.Background(), SubscribeRequest{NodeID: "web1.example"}, func(msg Message) error {
		if msg.T == MsgJob {
			got = len(msg.Kwarg["blob"].(string))
		}
		return nil
	})
	if err != nil {
		t.Fatalf("the stream ended while a line was arriving: %v", err)
	}
	if got != len(blob) {
		t.Fatalf("the node got a blob of %d bytes, sent %d", got, len(blob))
	}
	// Or the link was not slow, and this tested nothing.
	if took := time.Since(began); took < MinStreamSilence {
		t.Fatalf("the line arrived in %s, inside the silence limit", took)
	}
}

// slowListener's connections send 1 KiB every 100ms.
type slowListener struct{ net.Listener }

func (l slowListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return slowConn{c}, nil
}

type slowConn struct{ net.Conn }

func (c slowConn) Write(p []byte) (int, error) {
	written := 0
	for written < len(p) {
		time.Sleep(100 * time.Millisecond)
		n, err := c.Conn.Write(p[written:min(written+1024, len(p))])
		written += n
		if err != nil {
			return written, err
		}
	}
	return written, nil
}
