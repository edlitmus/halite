package api

import (
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/policy"
)

// An edit to policy.yaml reaches a running API (DIVERGENCE 5.979). Taking a
// binding away used to reach no login until a restart (5.909); now the
// next login is given only what the file still binds. A rule taken off a
// role reaches a token already issued with that role, because a token
// holds role names and each request reads the role's rules from the
// policy as it is. And a file that stops loading authorizes nothing, and
// says so with a 503, until it is fixed.
func TestAPolicyEditReachesTheRunningAPI(t *testing.T) {
	l, _ := executeLab(t, "")
	path := filepath.Join(t.TempDir(), "policy.yaml")
	var mu sync.Mutex
	now := time.Unix(1_800_000_000, 0)
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	step := 0
	write := func(body string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		step++
		stamp := time.Unix(1_700_000_000+int64(step)*1000, 0)
		if err := os.Chtimes(path, stamp, stamp); err != nil {
			t.Fatal(err)
		}
	}
	settle := func() {
		t.Helper()
		_, _ = l.server.PolicySource.Current()
		mu.Lock()
		now = now.Add(time.Second)
		mu.Unlock()
		_, _ = l.server.PolicySource.Current()
	}
	run := func(token string) int {
		t.Helper()
		res, _ := l.post(t, PathRun, `{"tgt":"web1","fun":"test.ping"}`, token)
		return res.StatusCode
	}

	write(`
roles:
  administrator:
    - target: '*'
      functions: ['*']
bindings:
  - principal: 'local:ed'
    roles: ['administrator']
`)
	source, err := policy.OpenSource(path, policy.SourceOptions{Now: clock, Settle: time.Second, Prepare: catalogued})
	if err != nil {
		t.Fatal(err)
	}
	l.server.Policy = nil
	l.server.PolicySource = source

	before := l.login(t, "ed", "hunter2")
	if !slices.Contains(before.Roles, "administrator") {
		t.Fatalf("at start the login was given %v, want administrator among them", before.Roles)
	}
	if code := run(before.Token); code == http.StatusForbidden {
		t.Fatalf("at start test.ping was refused")
	}

	// The binding goes; the role stays defined.
	write(`
roles:
  administrator:
    - target: '*'
      functions: ['*']
bindings: []
`)
	settle()
	after := l.login(t, "ed", "hunter2")
	if slices.Contains(after.Roles, "administrator") {
		t.Errorf("a login after the binding was removed was given %v: the edit did not reach the API", after.Roles)
	}

	// The role loses test.ping: the token issued before the edit loses it too.
	write(`
roles:
  administrator:
    - target: '*'
      functions: ['test.version']
bindings: []
`)
	settle()
	if code := run(before.Token); code != http.StatusForbidden {
		t.Errorf("after the role lost test.ping, a token holding the role answered %d, want 403", code)
	}

	// A file that stops loading: nothing is authorized, and nobody logs in
	// to a token without the policy's roles.
	write("roles: [not a mapping\n")
	settle()
	if code := run(before.Token); code != http.StatusServiceUnavailable {
		t.Errorf("with a broken policy a request answered %d, want 503", code)
	}
	res, body := l.post(t, PathLogin, `{"username":"ed","password":"hunter2"}`, "")
	if res.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("with a broken policy a login answered %d: %s; want 503", res.StatusCode, body)
	}
}
