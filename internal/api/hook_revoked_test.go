package api

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A sender whose certificate's fingerprint is in hook_client_revoked is
// refused through the real handshake, and editing the file takes effect
// with no restart. Only the issuer and the name were checked, so a
// withdrawn sender kept firing the hook until its certificate expired
// (finding 97 of the 2026-12-10 audit, DIVERGENCE 5.947).
func TestARevokedHookSenderIsRefused(t *testing.T) {
	senders := newSenderCA(t, "hook senders")
	lab := newMTLSLab(t, senders)
	withdrawn := sender(t, senders, "ci.example")
	reissued := sender(t, senders, "ci.example")
	digest := sha256.Sum256(withdrawn.Certificate[0])

	list := filepath.Join(t.TempDir(), "revoked")
	write := func(text string) {
		t.Helper()
		if err := os.WriteFile(list, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("# withdrawn 2026-12-17\nsha256:" + strings.ToUpper(hex.EncodeToString(digest[:])) + "\n")
	revoked, err := OpenRevokedSenders(list)
	if err != nil {
		t.Fatal(err)
	}
	lab.server.Hooks.Revoked = revoked

	if status, body, err := lab.deliverAs(t, withdrawn); err != nil || status != http.StatusUnauthorized || !strings.Contains(body, "revoked") {
		t.Errorf("the revoked sender got %d %s %v, want 401 saying it is revoked", status, body, err)
	}
	if status, body, err := lab.deliverAs(t, reissued); err != nil || status != http.StatusAccepted {
		t.Errorf("a reissued certificate for the same sender got %d %s %v, want it accepted", status, body, err)
	}

	write("")
	if status, body, err := lab.deliverAs(t, withdrawn); err != nil || status != http.StatusAccepted {
		t.Errorf("after the list was emptied the sender got %d %s %v, want it accepted without a restart", status, body, err)
	}

	write("not a fingerprint at all\n")
	if status, body, err := lab.deliverAs(t, reissued); err != nil || status != http.StatusUnauthorized {
		t.Errorf("with a list that will not parse a sender got %d %s %v, want it refused", status, body, err)
	}
	if _, err := OpenRevokedSenders(list); err == nil {
		t.Error("a list that will not parse was accepted at startup")
	}
}
