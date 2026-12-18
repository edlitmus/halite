package api

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"
)

// RevokedSenders is `hook_client_revoked`: the SHA-256 fingerprints of
// mtls hook sender certificates that are no longer admitted, one to a
// line.
//
// Only the issuer and the name were checked, so a sender whose access was
// withdrawn kept firing its hook for the rest of its certificate's life,
// and the only remedy was to replace the whole CA (finding 97 of the
// 2026-12-10 audit, DIVERGENCE 5.947). The file is read again whenever
// its modification time or size changes, so revoking a sender needs no
// restart; a file that cannot be read or parsed refuses every mtls
// delivery until it can, rather than admitting senders on an old list.
type RevokedSenders struct {
	path string

	mu      sync.Mutex
	modTime time.Time
	size    int64
	set     map[[sha256.Size]byte]bool
	err     error
}

// OpenRevokedSenders reads the list once, so that a file that is wrong
// at startup stops the service rather than refusing deliveries later.
func OpenRevokedSenders(path string) (*RevokedSenders, error) {
	r := &RevokedSenders{path: path}
	r.refresh()
	if r.err != nil {
		return nil, r.err
	}
	return r, nil
}

// Revoked reports whether the certificate is on the list, or an error
// when the list cannot be read, which the caller treats as a refusal.
func (r *RevokedSenders) Revoked(leaf *x509.Certificate) (bool, error) {
	if r == nil {
		return false, nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.refresh()
	if r.err != nil {
		return false, r.err
	}
	return r.set[sha256.Sum256(leaf.Raw)], nil
}

// refresh re-reads the file when it has changed. The caller holds mu, or
// is the constructor.
func (r *RevokedSenders) refresh() {
	info, err := os.Stat(r.path)
	if err != nil {
		r.err = fmt.Errorf("hook_client_revoked: %w", err)
		return
	}
	if r.set != nil && r.err == nil && info.ModTime().Equal(r.modTime) && info.Size() == r.size {
		return
	}
	raw, err := os.ReadFile(r.path)
	if err != nil {
		r.err = fmt.Errorf("hook_client_revoked: %w", err)
		return
	}
	set, err := parseRevokedSenders(raw)
	if err != nil {
		r.err = fmt.Errorf("hook_client_revoked: %s: %w", r.path, err)
		return
	}
	r.set, r.err, r.modTime, r.size = set, nil, info.ModTime(), info.Size()
}

// parseRevokedSenders reads one fingerprint a line, in hex, with or
// without colons and a `sha256:` prefix, as openssl and other tools
// print it. Blank lines and lines starting with `#` are skipped.
func parseRevokedSenders(raw []byte) (map[[sha256.Size]byte]bool, error) {
	set := map[[sha256.Size]byte]bool{}
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	for line := 1; scanner.Scan(); line++ {
		text := strings.TrimSpace(scanner.Text())
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		text = strings.TrimPrefix(strings.ToLower(text), "sha256:")
		text = strings.ReplaceAll(text, ":", "")
		digest, err := hex.DecodeString(text)
		if err != nil || len(digest) != sha256.Size {
			return nil, fmt.Errorf("line %d is not a SHA-256 certificate fingerprint", line)
		}
		set[[sha256.Size]byte(digest)] = true
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return set, nil
}
