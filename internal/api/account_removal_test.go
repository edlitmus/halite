package api

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/edlitmus/halite/internal/account"
)

// accountsOnDisk gives the lab an account file on disk, read the way
// serve reads it, and returns a function that rewrites it.
//
// Each rewrite moves the modification time on by a second, so that the
// change is seen however coarse the filesystem's clock is; what that
// leaves unproven is said in DIVERGENCE 5.842.
func accountsOnDisk(t *testing.T, l *lab, body string) func(string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "accounts.yaml")
	stamp := time.Now()
	write := func(body string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		stamp = stamp.Add(time.Second)
		if err := os.Chtimes(path, stamp, stamp); err != nil {
			t.Fatal(err)
		}
	}
	write(body)
	src, err := account.OpenSource(path)
	if err != nil {
		t.Fatal(err)
	}
	l.server.Accounts = src
	return write
}

func accountsYAML(t *testing.T, records ...string) string {
	t.Helper()
	hash, err := account.Hash("hunter2", account.MinIterations)
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	b.WriteString("accounts:\n")
	for _, r := range records {
		name, extra, _ := strings.Cut(r, " ")
		b.WriteString("  " + name + ":\n    hash: '" + hash + "'\n")
		if extra != "" {
			b.WriteString("    " + extra + "\n")
		}
	}
	return b.String()
}

// **Removing or disabling a local account ends what it can do, without a
// restart.** The API read accounts.yaml once, at start, and looked at an
// account only when it issued a token. So a person whose account was
// removed or set `disabled: true` kept every token they held, and could
// log in again and mint new ones -- after `token revoke --principal` too
// -- until somebody restarted the service, and the tokens minted in that
// window outlived the restart. DIVERGENCE 5.842.
func TestARemovedOrDisabledAccountEndsItsTokensAndLogins(t *testing.T) {
	l := newLab(t)
	write := accountsOnDisk(t, l, accountsYAML(t, "ed", "bob"))

	ed := l.login(t, "ed", "hunter2")
	bob := l.login(t, "bob", "hunter2")
	for _, tok := range []LoginResponse{ed, bob} {
		if res, body := l.get(t, PathToken, tok.Token); res.StatusCode != http.StatusOK {
			t.Fatalf("%s's token before any change: %d %s", tok.Principal, res.StatusCode, body)
		}
	}

	// ed is disabled and bob removed, in one edit of the file.
	write(accountsYAML(t, "ed disabled: true"))

	res, body := l.get(t, PathToken, ed.Token)
	if res.StatusCode != http.StatusUnauthorized || !strings.Contains(body, "disabled") {
		t.Errorf("ed's token after the account was disabled: %d %s", res.StatusCode, body)
	}
	res, body = l.get(t, PathToken, bob.Token)
	if res.StatusCode != http.StatusUnauthorized || !strings.Contains(body, "no longer exists") {
		t.Errorf("bob's token after the account was removed: %d %s", res.StatusCode, body)
	}
	for _, who := range []string{"ed", "bob"} {
		l.passTheLoginBackoff()
		res, body := l.post(t, PathLogin, `{"username":"`+who+`","password":"hunter2"}`, "")
		if res.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s logged in after the change: %d %s", who, res.StatusCode, body)
		}
	}

	// Putting the accounts back lets them log in again, and does not
	// bring back the tokens that were refused: those were revoked.
	write(accountsYAML(t, "ed", "bob"))
	l.passTheLoginBackoff()
	again := l.login(t, "ed", "hunter2")
	if res, body := l.get(t, PathToken, again.Token); res.StatusCode != http.StatusOK {
		t.Errorf("a fresh token after re-enabling: %d %s", res.StatusCode, body)
	}
	for _, tok := range []LoginResponse{ed, bob} {
		// Revoked, and said so: the clock the backoff moved could have
		// let the token lapse for idleness instead, which proves nothing.
		if res, body := l.get(t, PathToken, tok.Token); res.StatusCode != http.StatusUnauthorized ||
			!strings.Contains(body, "revoked") {
			t.Errorf("%s's old token with the account back: %d %s", tok.Principal, res.StatusCode, body)
		}
	}
}

// A file that will not parse refuses every local login and local token
// while it is broken -- the last good copy is the one that still holds
// whoever was being removed -- and revokes nothing, because a typo is not
// a decision about anybody. Fixed, the tokens work again.
func TestABrokenAccountFileRefusesLocalAccountsUntilItIsFixed(t *testing.T) {
	l := newLab(t)
	write := accountsOnDisk(t, l, accountsYAML(t, "ed"))
	ed := l.login(t, "ed", "hunter2")

	write("accounts:\n  ed: [this is not an account\n")
	res, body := l.get(t, PathToken, ed.Token)
	if res.StatusCode != http.StatusUnauthorized || !strings.Contains(body, "could not be read") {
		t.Errorf("ed's token with a broken file: %d %s", res.StatusCode, body)
	}
	l.passTheLoginBackoff()
	if res, body := l.post(t, PathLogin, `{"username":"ed","password":"hunter2"}`, ""); res.StatusCode != http.StatusUnauthorized {
		t.Errorf("ed logged in with a broken file: %d %s", res.StatusCode, body)
	}

	write(accountsYAML(t, "ed"))
	if res, body := l.get(t, PathToken, ed.Token); res.StatusCode != http.StatusOK {
		t.Errorf("ed's token once the file was fixed: %d %s", res.StatusCode, body)
	}
}

// An event stream opened before the account was disabled ends at the
// stream's next token check, saying why, as one whose token was revoked
// does (TestARevokedTokensEventStreamEnds). 5.842.
func TestADisabledAccountsEventStreamEnds(t *testing.T) {
	l, _ := streamLab(t)
	write := accountsOnDisk(t, l, accountsYAML(t, "ed"))
	out := l.login(t, "ed", "hunter2")
	lines, ended := openSSE(t, l, out.Token)
	awaitLine(t, lines, "event: halite/job/")

	write(accountsYAML(t, "ed disabled: true"))
	awaitEnd(t, ended, 3*time.Second, "its account was disabled")

	var said []string
	for line := range lines {
		said = append(said, line)
	}
	if !strings.Contains(strings.Join(said, "\n"), "is disabled") {
		t.Errorf("the stream ended without saying why: %q", said)
	}
}
