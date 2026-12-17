package transport

import (
	"context"
	"encoding/json"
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
