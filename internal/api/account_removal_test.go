package api

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/account"
)

// accountsOnDisk gives the lab an account file on disk, read the way
// serve reads it, and returns a function that rewrites it.
//
// Each rewrite moves the modification time on by a second, so that the
// change is seen however coarse the filesystem's clock is; what that
// leaves unproven is said in DIVERGENCE 5.842.
//
// And each is whole: written beside the file, stamped, and renamed over
// it. It was os.WriteFile on the file itself, which truncates and then
// writes, and a stream's token check that read the file in between saw
// it empty; TestADisabledAccountsEventStreamEnds failed so on macOS in
// CI, its stream ending "no longer exists" rather than "is disabled".
// The empty read is now refused rather than taken as no accounts (5.858),
// but a stream ends on a refusal too, so a torn write would still fail
// that test with a different reason. A test that means to show a torn
// file writes the torn bytes, whole (TestAnAccountFileReadMidWriteRevokesNothing).
func accountsOnDisk(t *testing.T, l *lab, body string) func(string) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "accounts.yaml")
	stamp := time.Now()
	write := func(body string) {
		t.Helper()
		next := filepath.Join(dir, "accounts.yaml.next")
		if err := os.WriteFile(next, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		stamp = stamp.Add(time.Second)
		if err := os.Chtimes(next, stamp, stamp); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(next, path); err != nil {
			t.Fatal(err)
		}
	}
	write(body)
	// The server's clock, so that moving it -- passTheLoginBackoff,
	// letTheAccountFileSettle -- moves how long the file has held still;
	// and the server's later looks queued here, not on timers that would
	// outlive the test.
	src, err := account.OpenSourceWithClock(path, l.server.now)
	if err != nil {
		t.Fatal(err)
	}
	l.server.Accounts = src
	l.server.after = func(_ time.Duration, f func()) {
		l.laterMu.Lock()
		defer l.laterMu.Unlock()
		l.later = append(l.later, f)
	}
	return write
}

// letTheAccountFileSettle moves the server's clock past accountSettle and
// runs the looks it scheduled, as their timers would have.
func (l *lab) letTheAccountFileSettle() {
	base := l.server.now().Add(accountSettle + time.Second)
	l.server.Now = func() time.Time { return base }
	l.laterMu.Lock()
	due := l.later
	l.later = nil
	l.laterMu.Unlock()
	for _, f := range due {
		f()
	}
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
	// bring back the tokens that were refused: those were revoked, once
	// the file had held the edit for accountSettle -- by the look the
	// server scheduled at the refusal, because neither token is
	// presented again before the accounts are back (5.858.1).
	l.letTheAccountFileSettle()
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
	awaitLine(t, lines, "event: halostat/job/")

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

// **A file read in the middle of being rewritten is not a decision about
// anybody.** os.WriteFile, `cat >`, and an editor that saves in place all
// truncate the file and then write it, and a request that lands between
// the two read an empty file. That parsed as a valid file naming no
// accounts, so every local token used in the gap was refused as "no
// longer exists" and revoked -- permanently, so the file arriving a
// moment later brought none of them back. It was seen as a CI failure of
// TestADisabledAccountsEventStreamEnds, whose stream ended saying the
// account no longer existed rather than that it was disabled. 5.858.
//
// The states here are each what a reader can see of a file being
// written from the start: nothing, the comment header, and the first
// line. None of them is a file anybody meant; each must refuse while it
// lasts and revoke nothing.
func TestAnAccountFileReadMidWriteRevokesNothing(t *testing.T) {
	full := accountsYAML(t, "ed")
	for name, torn := range map[string]string{
		"empty":               "",
		"the comment header":  "# /etc/halostat/accounts.yaml   mode 0600\n#\n",
		"the first line":      "accounts:\n",
		"the first line, cut": "accounts:",
	} {
		t.Run(name, func(t *testing.T) {
			l := newLab(t)
			write := accountsOnDisk(t, l, full)
			ed := l.login(t, "ed", "hunter2")

			write(torn)
			res, body := l.get(t, PathToken, ed.Token)
			if res.StatusCode != http.StatusUnauthorized || !strings.Contains(body, "could not be read") {
				t.Errorf("ed's token with the file at %s: %d %s", name, res.StatusCode, body)
			}

			write(full)
			if res, body := l.get(t, PathToken, ed.Token); res.StatusCode != http.StatusOK {
				t.Errorf("ed's token once the write finished: %d %s", res.StatusCode, body)
			}
		})
	}
}

// The path that failed in CI: an event stream whose token check reads the
// file mid-write. The stream ends -- a store that cannot be read ends a
// stream, by design (whileTokenHolds) -- but it says why truly, and the
// token it was opened with still works once the file is whole. 5.858.
func TestAStreamThatReadsAnAccountFileMidWriteRevokesNothing(t *testing.T) {
	l, _ := streamLab(t)
	full := accountsYAML(t, "ed")
	write := accountsOnDisk(t, l, full)
	out := l.login(t, "ed", "hunter2")
	lines, ended := openSSE(t, l, out.Token)
	awaitLine(t, lines, "event: halostat/job/")

	write("")
	awaitEnd(t, ended, 3*time.Second, "its account file was read mid-write")
	var said []string
	for line := range lines {
		said = append(said, line)
	}
	if !strings.Contains(strings.Join(said, "\n"), "could not be read") {
		t.Errorf("the stream ended without saying the file could not be read: %q", said)
	}

	write(full)
	if res, body := l.get(t, PathToken, out.Token); res.StatusCode != http.StatusOK {
		t.Errorf("the stream's token once the write finished: %d %s", res.StatusCode, body)
	}
}

// **A file torn after a complete account is not a removal of the ones
// after it.** 5.858 refused the torn files that name no accounts, and
// left this: `ed` and `bob`, the file cut just before `bob:`, parses as a
// valid file without bob, and nothing in the bytes tells it from an edit
// that removed him. bob's token was refused and revoked, and stayed
// revoked once the write finished. 5.858.1.
func TestAnAccountFileTornAfterAnAccountRevokesNothing(t *testing.T) {
	l := newLab(t)
	full := accountsYAML(t, "ed", "bob")
	write := accountsOnDisk(t, l, full)
	bob := l.login(t, "bob", "hunter2")

	write(full[:strings.Index(full, "  bob:")])
	res, body := l.get(t, PathToken, bob.Token)
	if res.StatusCode != http.StatusUnauthorized || !strings.Contains(body, "no longer exists") {
		t.Errorf("bob's token with the file torn before him: %d %s", res.StatusCode, body)
	}

	write(full)
	l.letTheAccountFileSettle()
	if res, body := l.get(t, PathToken, bob.Token); res.StatusCode != http.StatusOK {
		t.Errorf("bob's token once the write finished: %d %s", res.StatusCode, body)
	}
}

// A removal the file has already held for accountSettle is revoked on the
// refusal itself, with nothing left for later. 5.858.1.
func TestASettledRemovalIsRevokedAtOnce(t *testing.T) {
	l := newLab(t)
	write := accountsOnDisk(t, l, accountsYAML(t, "ed", "bob"))
	bob := l.login(t, "bob", "hunter2")

	write(accountsYAML(t, "ed"))
	l.server.accounts() // the edit is seen now, as a stat on any request would
	l.letTheAccountFileSettle()
	if res, body := l.get(t, PathToken, bob.Token); res.StatusCode != http.StatusUnauthorized ||
		!strings.Contains(body, "no longer exists") {
		t.Errorf("bob's token after the removal settled: %d %s", res.StatusCode, body)
	}
	l.laterMu.Lock()
	queued := len(l.later)
	l.laterMu.Unlock()
	if queued != 0 {
		t.Errorf("a settled removal left %d looks for later", queued)
	}

	write(accountsYAML(t, "ed", "bob"))
	if res, body := l.get(t, PathToken, bob.Token); res.StatusCode != http.StatusUnauthorized ||
		!strings.Contains(body, "revoked") {
		t.Errorf("bob's token with the account back: %d %s", res.StatusCode, body)
	}
}

// A file that never holds still is never taken as a decision: after
// accountSettleLooks the server stops looking, and the token, refused all
// along, is not revoked. 5.858.1.
func TestARevocationStopsWaitingForAFileThatKeepsChanging(t *testing.T) {
	l := newLab(t)
	full := accountsYAML(t, "ed", "bob")
	write := accountsOnDisk(t, l, full)
	bob := l.login(t, "bob", "hunter2")
	without := accountsYAML(t, "ed")

	write(without)
	if res, _ := l.get(t, PathToken, bob.Token); res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("bob's token after the removal: %d", res.StatusCode)
	}
	looks := 1
	for {
		l.laterMu.Lock()
		pending := len(l.later)
		l.laterMu.Unlock()
		if pending == 0 {
			break
		}
		if looks > accountSettleLooks {
			t.Fatalf("still looking after %d looks", looks)
		}
		write(without) // rewritten again, just before each look
		l.letTheAccountFileSettle()
		looks++
	}
	if looks != accountSettleLooks {
		t.Errorf("the server looked %d times; it should look %d", looks, accountSettleLooks)
	}

	write(full)
	if res, body := l.get(t, PathToken, bob.Token); res.StatusCode != http.StatusOK {
		t.Errorf("bob's token with the account back, never settled out: %d %s", res.StatusCode, body)
	}
}
