package hub

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/pki"
	"github.com/halostat/halostat/internal/transport"
)

// rotateToFinish runs `keys rotate-ca` begin, switch and finish on the
// lab's PKI directory, as the command does, and leaves the running hub to
// find it.
func rotateToFinish(t *testing.T, l *lab) {
	t.Helper()
	if _, _, err := l.files.BeginRotation(pki.ECDSAP384, "halostat test CA 2", 365*24*time.Hour, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := l.files.SwitchRotation(time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := l.files.FinishRotation(); err != nil {
		t.Fatal(err)
	}
}

// Audit finding 49. After `finish`, the listener refuses a new handshake
// from the old CA, but a connection the old CA admitted before then went
// on being served as its node or its operator. This holds the per-request
// half on its own: the CAs are read again without the reconcile loop,
// which would also close the connection, so what is refused here is
// refused by authenticated and operator. DIVERGENCE 5.863.
func TestARetiredCAsCertificateIsRefusedOnAnOpenConnection(t *testing.T) {
	l := newLabCAs(t, nil, true)
	node := l.enrolled(t, "web1.example")
	op := l.operator(t, "ed")
	ctx := context.Background()

	// Both connections open, and both served.
	grains := transport.GrainsRequest{Grains: json.RawMessage(`{"os":"FreeBSD"}`)}
	// The lab keeps no node data, so the handler refuses the grains --
	// after authenticated has let the request through, which is the part
	// held here.
	if err := node.PushGrains(ctx, grains); err == nil || !strings.Contains(err.Error(), "keeps no node data") {
		t.Fatalf("the node before the rotation: %v", err)
	}
	// And the lab has no policy, which the handler says once operator
	// has let the request through.
	if _, err := op.Metrics(ctx); err == nil || !strings.Contains(err.Error(), "nothing is authorized") {
		t.Fatalf("the operator before the rotation: %v", err)
	}

	rotateToFinish(t, l)
	if _, changed, err := l.server.Authority.ReloadCAs(); err != nil || !changed {
		t.Fatalf("the hub did not see the rotation: changed %v, %v", changed, err)
	}

	// No Reset: the same clients, on the connections the old CA admitted.
	// A new connection would be refused in the handshake, with a TLS
	// error rather than this refusal, so the text says which it was.
	err := node.PushGrains(ctx, grains)
	if err == nil || !strings.Contains(err.Error(), "no longer trusts") {
		t.Errorf("a node from the retired CA, on its open connection: %v", err)
	}
	_, err = op.Metrics(ctx)
	if err == nil || !strings.Contains(err.Error(), "no longer trusts") {
		t.Errorf("an operator from the retired CA, on its open connection: %v", err)
	}
}

// The other half: a node's subscribe stream is one request, admitted once
// and held open, so a check per request never sees it again and it would
// go on carrying jobs. The reconcile loop closes the connections a retired
// CA admitted when it finds the CAs have changed. A node the new CA issued
// keeps its stream. DIVERGENCE 5.863.
func TestRetiringACAClosesTheConnectionsItAdmitted(t *testing.T) {
	l := newLabCAs(t, nil, true)
	old := l.enrolled(t, "web1.example")

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	subscribe := func(c *transport.Client, nodeID string) (chan struct{}, chan error) {
		up := make(chan struct{})
		ended := make(chan error, 1)
		go func() {
			ended <- c.Subscribe(ctx, transport.SubscribeRequest{NodeID: nodeID}, func(msg transport.Message) error {
				if msg.T == transport.MsgPing {
					select {
					case <-up:
					default:
						close(up)
					}
				}
				return nil
			})
		}()
		return up, ended
	}
	oldUp, oldEnded := subscribe(old, "web1.example")
	select {
	case <-oldUp:
	case err := <-oldEnded:
		t.Fatalf("the old CA's node could not subscribe: %v", err)
	case <-ctx.Done():
		t.Fatal("the old CA's node never saw a ping")
	}

	// The new CA issues from `switch` on, so a node enrolled after it
	// holds the new CA's certificate.
	if _, _, err := l.files.BeginRotation(pki.ECDSAP384, "halostat test CA 2", 365*24*time.Hour, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := l.files.SwitchRotation(time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := l.server.reconcileOnce(); err != nil {
		t.Fatal(err)
	}
	fresh := l.enrolled(t, "web2.example")
	freshUp, freshEnded := subscribe(fresh, "web2.example")
	select {
	case <-freshUp:
	case err := <-freshEnded:
		t.Fatalf("the new CA's node could not subscribe: %v", err)
	case <-ctx.Done():
		t.Fatal("the new CA's node never saw a ping")
	}
	select {
	case err := <-oldEnded:
		t.Fatalf("the old CA's stream ended while the old CA was still trusted: %v", err)
	default:
	}

	if err := l.files.FinishRotation(); err != nil {
		t.Fatal(err)
	}
	if err := l.server.reconcileOnce(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-oldEnded:
	case <-time.After(5 * time.Second):
		t.Fatal("the stream the retired CA admitted is still open after the hub saw `finish`")
	}
	// Given a moment to be closed by mistake, the new CA's stream is not.
	select {
	case err := <-freshEnded:
		t.Fatalf("the new CA's stream was closed too: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
}
