package hub

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/halostat/halostat/internal/keystore"
)

// A relay may not claim a node whose key record exists and cannot be
// read: only a record that is not there lets it. A read failure let the
// claim through, and the node's jobs went by way of the relay (finding
// 114 of the 2026-12-10 audit, DIVERGENCE 5.952).
func TestARelayCannotClaimANodeWhoseRecordCannotBeRead(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "keys")
	store, err := keystore.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "web1.example.json"), []byte("not a record"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := &Server{RelaySubordinates: map[string][]string{"relay1.example": {"*"}},
		Authority: &keystore.Authority{Store: store}}

	if why := s.relayMayNotClaim("relay1.example", "web1.example"); !strings.Contains(why, "cannot be read") {
		t.Errorf("a node whose record cannot be read was claimable: %q", why)
	}
	if why := s.relayMayNotClaim("relay1.example", "edge1.example"); why != "" {
		t.Errorf("a node with no record here was refused: %q", why)
	}
}
