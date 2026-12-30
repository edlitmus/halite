package api

import (
	"net/http"
	"strings"
	"time"

	"github.com/halostat/halostat/internal/apitoken"
	"github.com/halostat/halostat/internal/ldap"
)

// ldapLogin authenticates against the estate's directory.
//
// It reaches this from `/v1/login` with `eauth: ldap`, because unlike
// OIDC it *is* a username and a password: the same request shape Salt's
// clients already send, which is the whole reason `eauth` exists.
//
// The directory decides. This service binds as the operator's own DN
// with the password they typed, and a directory that answers anything
// but success is a login that failed — this code never compares a
// password itself.
func (s *Server) ldapLogin(w http.ResponseWriter, r *http.Request, req LoginRequest) {
	// The same backoff as a local login, for the same guessing; there
	// is no hash here to cap, the directory does the comparing.
	// Keyed by source and name, and charged to the source's budget, for
	// the reasons the local login is: see loginLimit.
	source := loginSource(r)
	// The directory matches the name ignoring case and insignificant
	// space, so the backoff does too: `ED`, ` ed` are guesses at the same
	// account (DIVERGENCE 5.907), and so are `e d` and `e  d` (5.973).
	key := loginKey("ldap", source, ldapNameKey(req.Username))
	if s.loginThrottled(w, "ldap", source, key) {
		return
	}
	// A slot, as a local login takes one. The backoff is charged when a
	// bind fails, so requests sent at once all passed loginThrottled
	// before the first failure was recorded, and one source guessed as
	// fast as the directory answered binds (finding 29 of the 2026-12-10
	// audit, DIVERGENCE 5.905). Held for the bind only.
	if !s.logins().acquire() {
		s.m().authAttempts.With("ldap", "busy").Inc()
		s.warn("a login was refused: too many password checks are running",
			"remote", remoteHost(r))
		writeError(w, http.StatusServiceUnavailable,
			"too many logins are being checked; try again in a moment")
		return
	}
	identity, err := s.LDAP.Authenticate(req.Username, req.Password)
	s.logins().release()
	if err != nil {
		s.loginFailed(source, key)
		s.m().authAttempts.With("ldap", "refused").Inc()
		// One message for every failure, as the local path gives. Which
		// of them it was goes to the log: the difference between "no
		// such user" and "wrong password" is the difference between a
		// guess and a confirmed name, and the difference between either
		// and "the directory is down" is the estate's problem rather
		// than the operator's.
		s.warn("ldap login refused",
			"username", req.Username, "remote", remoteHost(r),
			"reason", ldap.Classify(err), "error", err.Error())
		writeError(w, http.StatusUnauthorized, "those credentials were not accepted")
		return
	}
	// The password was right, whatever the directory maps it to.
	s.logins().succeeded(key)

	if len(identity.Roles) == 0 {
		s.m().authAttempts.With("ldap", "unmapped").Inc()
		s.warn("an operator authenticated and is bound to no role",
			"principal", identity.Principal,
			"groups", strings.Join(identity.Groups, ","),
			"remote", remoteHost(r))
		writeError(w, http.StatusForbidden,
			"you authenticated, and none of your groups ("+
				describeGroups(identity.Groups)+
				") is mapped to a role in this estate")
		return
	}

	token, secret, err := s.Tokens.Issue(apitoken.Options{
		Principal: identity.Principal,
		Roles:     identity.Roles,
		Lifetime:  s.TokenLifetime,
		IdleFor:   s.TokenIdle,
	})
	if err != nil {
		s.warn("could not issue a token", "principal", identity.Principal, "error", err.Error())
		writeError(w, http.StatusInternalServerError, "the token could not be issued")
		return
	}
	s.m().authAttempts.With("ldap", "accepted").Inc()
	s.m().tokensIssued.With("ldap").Inc()
	namePrincipal(w, token.Principal)
	s.info("login", "principal", token.Principal, "token_id", token.ID,
		"method", "ldap", "dn", identity.DN, "remote", remoteHost(r),
		"groups", strings.Join(identity.Groups, ","),
		"roles", strings.Join(token.Roles, ","))

	writeJSON(w, http.StatusOK, LoginResponse{
		Token:     secret,
		TokenID:   token.ID,
		Principal: token.Principal,
		Roles:     token.Roles,
		Expires:   token.Expires.UTC().Format(time.RFC3339),
	})
}

// describeGroups bounds a group list for a message, so a directory with
// a hundred groups does not produce a hundred-line answer.
func describeGroups(groups []string) string {
	const most = 10
	if len(groups) == 0 {
		return "no groups"
	}
	if len(groups) <= most {
		return strings.Join(groups, ", ")
	}
	return strings.Join(groups[:most], ", ") + " and more"
}

// ldapNameKey is the name as the directory matches it, for keying the
// backoff: folded to lower case, with leading, trailing and repeated
// spaces gone, which is what caseIgnoreMatch on uid does. Keyed on the
// bytes typed, ALICE, Alice and alice each had a backoff of their own and
// all bound as one account, so guessing at it was bounded only by the
// per-source budget (finding 120 of the 2026-12-10 audit, DIVERGENCE
// 5.973). Only the key: the name the directory is asked for is unchanged.
func ldapNameKey(name string) string {
	return strings.ToLower(strings.Join(strings.Fields(name), " "))
}
