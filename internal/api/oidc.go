package api

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/halostat/halostat/internal/apitoken"
	"github.com/halostat/halostat/internal/oidc"
)

// AuthStateTTL is how long an interactive login may sit between the
// redirect out and the callback back.
//
// Short: it is the time a person takes to log in at their provider, not
// a session. A pending login is a nonce and a PKCE verifier held in
// memory, and holding them for hours widens the window in which a stolen
// authorization code is worth anything.
const AuthStateTTL = 10 * time.Minute

// pendingAuth holds the interactive logins that have been started and
// not yet come back.
//
// In memory, deliberately. A pending login is worthless after ten
// minutes and meaningless to another process, and persisting the PKCE
// verifier would put a short-lived secret on disk for no gain. The cost
// is that a service restart mid-login makes the operator start again,
// which takes them one click.
type pendingAuth struct {
	mu    sync.Mutex
	byKey map[string]pendingLogin
	// order is the states in the order they were put, so that sweep can
	// stop at the first one still live instead of reading every entry.
	order []string
	// bySource counts the logins each source has pending, so that one
	// source cannot hold the whole table.
	bySource map[string]int
	now      func() time.Time
}

// maxPendingLogins bounds the logins in flight at once.
//
// `POST /v1/login/oidc` is unauthenticated and every call holds a
// nonce and a PKCE verifier here for AuthStateTTL. With no bound, and a
// sweep that read the whole map on every call, a flood grew the map
// without limit and made each new login slower than the last: 40,000
// pending made 30,000 more take 4.5 seconds, under the one lock every
// login shares. DIVERGENCE 5.230.
//
// A thousand is hundreds of times the operators an estate has logging
// in within ten minutes. Past it a new login is refused rather than an
// old one evicted: eviction would fail somebody half way through
// logging in, quietly, where a refusal is said at once and logged.
const maxPendingLogins = 1024

var errTooManyLogins = errors.New("too many OIDC logins are in progress")

// maxPendingPerSource bounds the logins one source may have in flight.
// maxPendingLogins alone was one table for everybody, and anybody could
// fill it: about 1024 anonymous starts every ten minutes from one address
// refused every operator's OIDC login with 503 (finding 30 of the
// 2026-12-10 audit, DIVERGENCE 5.894). Sixteen is an operator retrying,
// or a few operators behind one NAT; filling the table now takes 64
// sources.
const maxPendingPerSource = 16

var errTooManyFromSource = errors.New("too many OIDC logins are in progress from this address")

func newPendingAuth(now func() time.Time) *pendingAuth {
	return &pendingAuth{byKey: map[string]pendingLogin{}, bySource: map[string]int{}, now: now}
}

// allows reports whether source may start another login now. It is asked
// before the provider is, so that a source past its share costs the
// provider nothing either; put asks again under the same lock as the
// insert, which is the check that holds.
func (p *pendingAuth) allows(source string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.sweep()
	return p.roomLocked(source)
}

func (p *pendingAuth) roomLocked(source string) error {
	if p.bySource[source] >= maxPendingPerSource {
		return errTooManyFromSource
	}
	if len(p.byKey) >= maxPendingLogins {
		return errTooManyLogins
	}
	return nil
}

// forget removes a login and its source's count. The caller holds the lock.
func (p *pendingAuth) forget(state string) {
	login, ok := p.byKey[state]
	if !ok {
		return
	}
	delete(p.byKey, state)
	if p.bySource[login.source]--; p.bySource[login.source] <= 0 {
		delete(p.bySource, login.source)
	}
}

// pendingLogin is one login in progress: what the provider exchange needs,
// and the digest of the secret that only the caller who started it holds.
type pendingLogin struct {
	req    *oidc.AuthRequest
	secret [sha256.Size]byte
	source string
}

// put holds a login until its callback, with the secret its starter was
// given.
func (p *pendingAuth) put(req *oidc.AuthRequest, secret, source string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.sweep()
	if err := p.roomLocked(source); err != nil {
		return err
	}
	p.byKey[req.State] = pendingLogin{req: req, secret: sha256.Sum256([]byte(secret)), source: source}
	p.bySource[source]++
	if len(p.order) >= 2*maxPendingLogins {
		p.compact()
	}
	p.order = append(p.order, req.State)
	return nil
}

// compact drops from order every state no longer pending. The caller
// holds the lock.
//
// take removes a login from the map and leaves its place in order for
// sweep, and sweep stops at the first login still live. So one live login
// at the head, and a start and a callback repeated behind it, grew order
// by one each time without bound, under the cap on the map, and the sweep
// that finally reached them walked them all holding the lock every login
// shares (finding 98 of the 2026-12-10 audit, DIVERGENCE 5.971). Compacting
// at twice the cap leaves order at most that long, and each compaction is
// paid for by the maxPendingLogins appends since the last.
func (p *pendingAuth) compact() {
	kept := p.order[:0]
	for _, state := range p.order {
		if _, ok := p.byKey[state]; ok {
			kept = append(kept, state)
		}
	}
	clear(p.order[len(kept):])
	p.order = kept
}

// take returns a pending login and removes it, so a state is good once,
// if secret is the one its starter was given. With the wrong secret it
// returns nil and leaves the login where it is: a state seen in transit
// must not let its holder spend the login out from under the operator
// who started it. Its place in order stays until sweep reaches it, which
// costs one lookup then.
func (p *pendingAuth) take(state, secret string) *oidc.AuthRequest {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.sweep()
	login, ok := p.byKey[state]
	if !ok {
		return nil
	}
	presented := sha256.Sum256([]byte(secret))
	if subtle.ConstantTimeCompare(presented[:], login.secret[:]) != 1 {
		return nil
	}
	p.forget(state)
	return login.req
}

// sweep drops what has expired, oldest first, and stops at the first
// login still live: they were put in creation order, so everything
// after it is younger. The caller holds the lock.
func (p *pendingAuth) sweep() {
	cutoff := p.now().Add(-AuthStateTTL)
	i := 0
	for ; i < len(p.order); i++ {
		login, ok := p.byKey[p.order[i]]
		if ok && !login.req.Created.Before(cutoff) {
			break
		}
		if ok {
			p.forget(p.order[i])
		}
	}
	p.order = p.order[i:]
}

// AuthStartResponse tells a client where to send the operator.
type AuthStartResponse struct {
	// URL is the provider's authorization endpoint, fully formed.
	URL string `json:"url"`
	// State is what the callback must carry back.
	State string `json:"state"`
	// LoginSecret is what the callback must carry back too, and is told
	// to this caller alone. The state travels through the browser and the
	// provider's redirect, where a proxy, a log, an extension or another
	// local process on a loopback redirect can see it with the code; the
	// secret does not, so whoever saw them cannot finish the login.
	LoginSecret string `json:"login_secret"`
	// Expires is when this login stops being answerable.
	Expires string `json:"expires"`
}

// maxProviderErrorLog bounds what the callback's `error` and
// `error_description` put in the log. They are said to be the
// provider's words, but they arrive in an unauthenticated request body
// from whoever sent it, and nothing else bounded them below the request
// body limit (transport.MaxRequestBody, 64 MiB): that much of anybody's
// text per request, logged at warn.
// RFC 6749's error codes are a few words and its descriptions a
// sentence; 256 bytes keeps those whole.
const maxProviderErrorLog = 256

// clipForLog shortens a string from a request to at most max bytes,
// cut on a rune boundary, and says how long it was when it cuts.
func clipForLog(s string, max int) string {
	if len(s) <= max {
		return s
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return fmt.Sprintf("%s… (%d bytes)", s[:cut], len(s))
}

// stateRef names a login in the log without being its state.
//
// The state is the handle the callback presents, and logging it put
// the handle where everybody who reads the logs could see it while the
// login was still open. The code from the provider is needed as well to
// finish a login, so the handle alone does not complete one; but `take`
// removes a pending login on any callback that names its state, so a
// reader of the log could cancel a login in progress. A digest is enough
// to tie the start of a login to whatever is said about it later.
func stateRef(state string) string {
	sum := sha256.Sum256([]byte(state))
	return hex.EncodeToString(sum[:6])
}

// oidcStart is `POST /v1/login/oidc`: begin an interactive login.
//
// Unauthenticated, like `/v1/login` — it is how somebody with no token
// gets one. It discloses no estate state: the answer is the provider's
// own URL and a random handle.
func (s *Server) oidcStart(w http.ResponseWriter, r *http.Request) {
	if s.OIDC == nil {
		writeError(w, http.StatusNotFound, "this service is not configured with an OIDC provider")
		return
	}
	source := remoteHost(r)
	if err := s.pending().allows(source); err != nil {
		s.refuseOIDCStart(w, err, source)
		return
	}
	req, err := s.OIDC.StartAuth(r.Context())
	if err != nil {
		// The provider's words go to the log; the caller is told the
		// login could not start. A discovery failure names internal
		// endpoints, and this endpoint has no token behind it.
		s.warn("an OIDC login could not be started", "error", err.Error())
		writeError(w, http.StatusBadGateway, "the identity provider could not be reached")
		return
	}
	secret := rand.Text()
	if err := s.pending().put(req, secret, source); err != nil {
		s.refuseOIDCStart(w, err, source)
		return
	}
	s.info("oidc login started", "login", stateRef(req.State), "remote", remoteHost(r))
	writeJSON(w, http.StatusOK, AuthStartResponse{
		URL:         req.URL,
		State:       req.State,
		LoginSecret: secret,
		Expires:     s.now().Add(AuthStateTTL).UTC().Format(time.RFC3339),
	})
}

// refuseOIDCStart answers a start that the pending table has no room for:
// 429 when it is this source's share that is full, 503 when it is the
// table.
func (s *Server) refuseOIDCStart(w http.ResponseWriter, err error, source string) {
	if errors.Is(err, errTooManyFromSource) {
		s.warn("an OIDC login was refused: too many are in progress from this address",
			"limit", maxPendingPerSource, "remote", source)
		writeError(w, http.StatusTooManyRequests,
			"too many logins are in progress from this address; try again in a few minutes")
		return
	}
	s.warn("an OIDC login was refused: too many are in progress",
		"limit", maxPendingLogins, "remote", source)
	writeError(w, http.StatusServiceUnavailable,
		"too many logins are in progress; try again in a few minutes")
}

// OIDCCallbackRequest is what the client posts after the provider sends
// the operator back.
type OIDCCallbackRequest struct {
	Code  string `json:"code"`
	State string `json:"state"`
	// LoginSecret is AuthStartResponse's, from the caller that started
	// this login.
	LoginSecret string `json:"login_secret"`
	// Error is what the provider said when it refused, passed through
	// so the operator sees it rather than a generic failure.
	Error       string `json:"error,omitempty"`
	Description string `json:"error_description,omitempty"`
}

// oidcCallback is `POST /v1/login/oidc/callback`: finish one.
func (s *Server) oidcCallback(w http.ResponseWriter, r *http.Request) {
	if s.OIDC == nil {
		writeError(w, http.StatusNotFound, "this service is not configured with an OIDC provider")
		return
	}
	var req OIDCCallbackRequest
	if err := readJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Error != "" {
		s.m().authAttempts.With("oidc", "refused").Inc()
		s.warn("the provider refused a login",
			"error", clipForLog(req.Error, maxProviderErrorLog),
			"description", clipForLog(req.Description, maxProviderErrorLog),
			"remote", remoteHost(r))
		writeError(w, http.StatusUnauthorized, "the identity provider refused this login")
		return
	}
	// Taken, not read: a state is good once, so an authorization
	// response replayed a second time finds nothing waiting.
	//
	// And only with the login secret. The code and state alone used to
	// finish any login, and the PKCE verifier, held here, did not help:
	// whoever saw the provider's redirect posted them and was issued a
	// token with the operator's roles (finding 63 of the 2026-12-10
	// audit).
	//
	// A callback with no code is refused before take, so it does not
	// spend the login: a start and an empty-code callback, repeated, was
	// how one client grew the pending order (finding 98 of the 2026-12-10
	// audit, DIVERGENCE 5.976). Refused alike, so that it says no more
	// than any other failure.
	if req.Code == "" {
		s.m().authAttempts.With("oidc", "refused").Inc()
		s.warn("an OIDC callback carried no code", "remote", remoteHost(r))
		writeError(w, http.StatusUnauthorized, "those credentials were not accepted")
		return
	}
	pending := s.pending().take(req.State, req.LoginSecret)
	if pending == nil {
		s.m().authAttempts.With("oidc", "refused").Inc()
		s.warn("an OIDC callback matched no login in progress", "remote", remoteHost(r))
		writeError(w, http.StatusUnauthorized, "those credentials were not accepted")
		return
	}

	identity, err := s.OIDC.Exchange(r.Context(), req.Code, pending)
	if err != nil {
		s.m().authAttempts.With("oidc", "refused").Inc()
		s.warn("an OIDC login failed", "remote", remoteHost(r), "error", err.Error())
		writeError(w, http.StatusUnauthorized, "those credentials were not accepted")
		return
	}
	s.issueForIdentity(w, r, identity)
}

// oidcToken is `POST /v1/login/oidc/token`: a caller that already holds
// a token from the provider presents it directly.
//
// This is how a CI job authenticates. It has no browser, so there is no
// authorization code and no nonce; the assertion is the token itself,
// verified against the same issuer, audience, and key set.
func (s *Server) oidcToken(w http.ResponseWriter, r *http.Request) {
	if s.OIDC == nil {
		writeError(w, http.StatusNotFound, "this service is not configured with an OIDC provider")
		return
	}
	var req struct {
		Token string `json:"token"`
	}
	if err := readJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Token == "" {
		writeError(w, http.StatusBadRequest, "this endpoint takes a token from the identity provider")
		return
	}
	identity, err := s.OIDC.VerifyToken(r.Context(), req.Token)
	if err != nil {
		s.m().authAttempts.With("oidc", "refused").Inc()
		s.warn("an OIDC token was refused", "remote", remoteHost(r), "error", err.Error())
		writeError(w, http.StatusUnauthorized, "that token was not accepted")
		return
	}
	s.issueForIdentity(w, r, identity)
}

// issueForIdentity turns a verified provider identity into a token of
// this service's own.
//
// The roles are the ones the mapping produced, frozen at issue like
// every other token's. An operator whose groups map to nothing is told
// which groups they had, because "you are in these groups and none of
// them is mapped" is actionable where "access denied" is not.
func (s *Server) issueForIdentity(w http.ResponseWriter, r *http.Request, identity *oidc.Identity) {
	if len(identity.Roles) == 0 {
		s.m().authAttempts.With("oidc", "unmapped").Inc()
		s.warn("an operator authenticated and is bound to no role",
			"principal", identity.Principal,
			"groups", strings.Join(identity.Groups, ","),
			"remote", remoteHost(r))
		writeError(w, http.StatusForbidden,
			"you authenticated, and none of your groups ("+
				oidc.DescribeGroups(identity.Groups)+
				") is mapped to a role in this estate")
		return
	}

	lifetime := s.TokenLifetime
	// A session never outlives the assertion it was made on: a provider
	// that expires a token in ten minutes has said something about how
	// long it trusts the operator, and this service does not extend it.
	if !identity.Expiry.IsZero() {
		until := identity.Expiry.Sub(s.now())
		if until <= 0 {
			// Past its expiry and still inside the verifier's clock
			// skew. That allowance is for clocks that disagree, not a
			// session: this took the whole TokenLifetime, so a token a
			// provider let expire became twelve hours here (finding 31
			// of the 2026-12-10 audit, DIVERGENCE 5.906).
			s.m().authAttempts.With("oidc", "refused").Inc()
			s.warn("an OIDC assertion was refused: it has expired",
				"principal", identity.Principal, "expired", identity.Expiry.UTC().Format(time.RFC3339),
				"remote", remoteHost(r))
			writeError(w, http.StatusUnauthorized, "that token was not accepted")
			return
		}
		if until < lifetime {
			lifetime = until
		}
	}

	token, secret, err := s.Tokens.Issue(apitoken.Options{
		Principal: identity.Principal,
		Roles:     identity.Roles,
		Lifetime:  lifetime,
		IdleFor:   s.TokenIdle,
	})
	if err != nil {
		s.warn("could not issue a token", "principal", identity.Principal, "error", err.Error())
		writeError(w, http.StatusInternalServerError, "the token could not be issued")
		return
	}
	s.m().authAttempts.With("oidc", "accepted").Inc()
	s.m().tokensIssued.With("oidc").Inc()
	namePrincipal(w, token.Principal)
	s.info("login", "principal", token.Principal, "token_id", token.ID,
		"method", "oidc", "remote", remoteHost(r),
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

func (s *Server) pending() *pendingAuth {
	s.pendingOnce.Do(func() { s.pendingAuths = newPendingAuth(s.now) })
	return s.pendingAuths
}
