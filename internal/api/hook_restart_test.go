package api

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

// A delivery accepted before a restart is refused after it, inside its
// replay window, and one signed after the restart is accepted. The nonce
// record was memory alone, so a captured delivery was good again after
// every restart (finding 96 of the 2026-12-10 audit, DIVERGENCE 5.949).
func TestADeliveryFromBeforeARestartIsNotAcceptedAgain(t *testing.T) {
	l, _ := hookLab(t, hmacHook)
	body := `{"a":1}`
	before := time.Now().Add(-2 * time.Minute).UTC().Format(time.RFC3339)
	captured := sign("s3cret", before, body)
	if res, out := l.deliver(t, "deploy", body, before, captured); res.StatusCode != http.StatusAccepted {
		t.Fatalf("the original delivery answered %d: %s", res.StatusCode, out)
	}

	restarted := NewHooks(parseHooks(t, hmacHook))
	restarted.Started = time.Now()
	l.server.Hooks = restarted

	res, out := l.deliver(t, "deploy", body, before, captured)
	if res.StatusCode != http.StatusUnauthorized || !strings.Contains(out, "signed before this service started") {
		t.Errorf("the captured delivery after a restart answered %d: %s", res.StatusCode, out)
	}
	fresh := time.Now().UTC().Format(time.RFC3339)
	if res, out := l.deliver(t, "deploy", body, fresh, sign("s3cret", fresh, body)); res.StatusCode != http.StatusAccepted {
		t.Errorf("a delivery signed after the restart answered %d: %s", res.StatusCode, out)
	}
}
