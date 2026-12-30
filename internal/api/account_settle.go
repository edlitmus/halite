package api

import (
	"strings"
	"time"

	"github.com/halostat/halostat/internal/account"
)

// accountSettle is how long the account file must have held a removal,
// unchanged, before a token is revoked for it.
//
// Refusing is immediate and costs nothing if it was wrong: the next
// request, once the file says otherwise, is served. Revoking is
// permanent, and a removal read from the file is not always one somebody
// made. An editor that saves in place, `cat >`, and os.WriteFile truncate
// the file and then write it, and a read between the two can see the
// file cut just after a complete account. That parses, as a file without
// everybody after the cut, and nothing in the bytes tells it from an
// edit that removed them; their tokens were revoked by a file that
// existed for a moment (DIVERGENCE 5.858.1). 5.858 closed the cuts that
// leave no account at all, which are refused; this closes the rest the
// only way they can be told apart, which is that a write finishes and an
// edit stays.
//
// Ten seconds is long against any write of a file this size, which takes
// milliseconds, and short against anything else: the token is refused
// throughout, and an event stream ends at its next check, as before. A
// write that pauses longer than this part-way -- `cat >` typed by hand --
// still reads as a removal; the handbook says to save the file whole.
const accountSettle = 10 * time.Second

// accountSettleLooks bounds how many times a revocation waits for a file
// that keeps changing. Past it the removal is not revoked, and is looked
// at again the next time the token is refused; refusing it does not
// depend on any of this.
const accountSettleLooks = 6

// steadier is an account source that can say whether an answer has held
// still: an *account.Source. An *account.File, read once, never changes,
// so a removal in it is as settled as it will be.
type steadier interface {
	Steady(f *account.File, d time.Duration) (bool, time.Duration)
}

// revokeOnceSettled revokes a token whose local account is removed or
// disabled, now if the account file has held that for accountSettle, and
// otherwise looks again when it could have. It is called on a refusal,
// which has already been answered: none of this delays a response.
//
// The look that comes later matters as much as the wait. Without it, a
// token refused in the ten seconds after an edit and never presented
// again would not be revoked, and putting the account back would bring
// it back, which 5.842 promised it would not.
func (s *Server) revokeOnceSettled(id, principal string) {
	s.settlingMu.Lock()
	if s.settling[id] {
		s.settlingMu.Unlock()
		return
	}
	if s.settling == nil {
		s.settling = map[string]bool{}
	}
	s.settling[id] = true
	s.settlingMu.Unlock()
	s.settleRevocation(id, principal, 1)
}

func (s *Server) settleRevocation(id, principal string, look int) {
	wait, done := s.revokeIfSettled(id, principal)
	if !done && look < accountSettleLooks {
		s.schedule(wait, func() { s.settleRevocation(id, principal, look+1) })
		return
	}
	if !done {
		s.warn("a token for a removed local account was not revoked, because the account file kept changing; "+
			"it is refused while the account is gone, and looked at again when it is next presented",
			"principal", principal, "token_id", id)
	}
	s.settlingMu.Lock()
	delete(s.settling, id)
	s.settlingMu.Unlock()
}

// revokeIfSettled is one look: done when the token was revoked or no
// longer needs to be, and otherwise how long to wait for the next.
func (s *Server) revokeIfSettled(id, principal string) (wait time.Duration, done bool) {
	f, err := s.accounts()
	if err != nil {
		// Most likely the same write, caught at a point that will not
		// parse. Nothing is decided on it.
		return accountSettle, false
	}
	name, _ := strings.CutPrefix(principal, "local:")
	if acct, found := f.Lookup(name); found && !acct.Disabled {
		return 0, true // the account is back, or was never gone
	}
	if st, ok := s.Accounts.(steadier); ok {
		if steady, wait := st.Steady(f, accountSettle); !steady {
			return wait, false
		}
	}
	if _, err := s.Tokens.Revoke(id); err == nil {
		s.m().tokensRevoked.Inc()
	}
	return 0, true
}

func (s *Server) schedule(d time.Duration, f func()) {
	if s.after != nil {
		s.after(d, f)
		return
	}
	time.AfterFunc(d, f)
}
