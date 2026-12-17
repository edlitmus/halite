package api

import (
	"net/http"
	"strings"
	"testing"
)

// A login body past MaxLoginBody is refused for its size, before any
// credential is looked at. The server's own limit is 64 MiB, so a
// 100 KiB password was decoded and checked, and a few dozen anonymous
// requests that size and larger at once ran the service out of memory
// (finding 32 of the 2026-12-10 audit). One just under the limit is
// still read, and refused only for being wrong.
func TestALoginBodyPastTheAnonymousLimitIsRefusedForItsSize(t *testing.T) {
	l := newLab(t)
	big := `{"username":"ed","password":"` + strings.Repeat("x", 100<<10) + `"}`
	res, body := l.post(t, PathLogin, big, "")
	if res.StatusCode == http.StatusUnauthorized || res.StatusCode == http.StatusOK {
		t.Errorf("a %d-byte login body was read and judged (%d): %s", len(big), res.StatusCode, body)
	}
	if !strings.Contains(strings.ToLower(body), "too large") {
		t.Errorf("the refusal does not say the body was too large: %d %s", res.StatusCode, body)
	}
	small := `{"username":"ed","password":"` + strings.Repeat("x", MaxLoginBody-200) + `"}`
	if res, body := l.post(t, PathLogin, small, ""); res.StatusCode != http.StatusUnauthorized {
		t.Errorf("a %d-byte login body was not judged as a login: %d %s", len(small), res.StatusCode, body)
	}
}
