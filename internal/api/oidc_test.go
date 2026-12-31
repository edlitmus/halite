package api

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/oidc"
)

// fakeIDP is an identity provider: discovery, keys, and a token
// endpoint that mints what the test asks for.
type fakeIDP struct {
	server *httptest.Server
	key    *rsa.PrivateKey
	// groups is what the next token will claim.
	groups []string
	// nonce is echoed into the token, so a test can mint one for
	// another login.
	nonce string
	// subject names the operator.
	subject string
	// expiry overrides the token's, for the session-bounding test.
	expiry time.Time
}

func newFakeIDP(t *testing.T) *fakeIDP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeIDP{key: key, groups: []string{"platform"}, subject: "ed"}

	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		writeIDPJSON(w, map[string]any{
			"issuer":                 f.server.URL,
			"authorization_endpoint": f.server.URL + "/authorize",
			"token_endpoint":         f.server.URL + "/token",
			"jwks_uri":               f.server.URL + "/keys",
		})
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, r *http.Request) {
		pub := &f.key.PublicKey
		writeIDPJSON(w, map[string]any{"keys": []map[string]any{{
			"kty": "RSA", "kid": "k1", "use": "sig",
			"n": base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
		}}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		writeIDPJSON(w, map[string]any{"id_token": f.mint(t), "token_type": "Bearer"})
	})
	f.server = httptest.NewTLSServer(mux)
	t.Cleanup(f.server.Close)
	return f
}

// mint signs an ID token with whatever the fake is currently set to say.
func (f *fakeIDP) mint(t *testing.T) string {
	t.Helper()
	expiry := f.expiry
	if expiry.IsZero() {
		expiry = time.Now().Add(time.Hour)
	}
	claims := map[string]any{
		"iss": f.server.URL, "sub": f.subject, "aud": "halostat",
		"exp": expiry.Unix(), "iat": time.Now().Unix(),
		"groups": f.groups,
	}
	if f.nonce != "" {
		claims["nonce"] = f.nonce
	}
	header := map[string]any{"alg": "RS256", "kid": "k1", "typ": "JWT"}
	hb, _ := json.Marshal(header)
	cb, _ := json.Marshal(claims)
	signed := base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(cb)
	digest := sha256.Sum256([]byte(signed))
	sig, err := rsa.SignPKCS1v15(rand.Reader, f.key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return signed + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func writeIDPJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// oidcLab is an API with a provider behind it.
func oidcLab(t *testing.T, roleMap map[string][]string) (*lab, *fakeIDP) {
	t.Helper()
	l, _ := executeLab(t, `
roles:
  operator:
    - target: '*'
      functions: ['*']
      runners: ['*']
bindings:
  - principal: 'oidc:ed'
    roles: ['operator']
`)
	idp := newFakeIDP(t)
	if roleMap == nil {
		roleMap = map[string][]string{"platform": {"operator"}}
	}
	provider, err := oidc.New(oidc.Config{
		Issuer:      idp.server.URL,
		ClientID:    "halostat",
		Audience:    "halostat",
		RedirectURL: "https://api.example/callback",
		GroupsClaim: "groups",
		RoleMap:     roleMap,
		Client:      idp.server.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	l.server.OIDC = provider
	return l, idp
}

func TestAnInteractiveOIDCLoginIssuesAToken(t *testing.T) {
	l, idp := oidcLab(t, nil)

	res, body := l.post(t, PathLoginOIDC, `{}`, "")
	if res.StatusCode != http.StatusOK {
		t.Fatalf("starting a login answered %d: %s", res.StatusCode, body)
	}
	var start AuthStartResponse
	if err := json.Unmarshal([]byte(body), &start); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(start.URL, "code_challenge_method=S256") {
		t.Errorf("the authorization URL is %s", start.URL)
	}

	// The provider mints a token for this login.
	idp.nonce = nonceFrom(t, start.URL)
	res, body = l.post(t, PathLoginOIDCBack,
		`{"code":"the-code","state":"`+start.State+`","login_secret":"`+start.LoginSecret+`"}`, "")
	if res.StatusCode != http.StatusOK {
		t.Fatalf("the callback answered %d: %s", res.StatusCode, body)
	}
	var login LoginResponse
	if err := json.Unmarshal([]byte(body), &login); err != nil {
		t.Fatal(err)
	}
	if login.Principal != "oidc:ed" {
		t.Errorf("the principal is %q", login.Principal)
	}
	if len(login.Roles) != 1 || login.Roles[0] != "operator" {
		t.Errorf("the roles are %v", login.Roles)
	}

	// And the token works against the estate.
	res, body = l.get(t, PathJobs, login.Token)
	if res.StatusCode != http.StatusOK {
		t.Errorf("the issued token was refused: %d %s", res.StatusCode, body)
	}
}

// A state is good once, so an authorization response replayed a second
// time finds nothing waiting.
func TestAnAuthorizationResponseCannotBeReplayed(t *testing.T) {
	l, idp := oidcLab(t, nil)

	res, body := l.post(t, PathLoginOIDC, `{}`, "")
	var start AuthStartResponse
	_ = json.Unmarshal([]byte(body), &start)
	idp.nonce = nonceFrom(t, start.URL)

	callback := `{"code":"the-code","state":"` + start.State + `","login_secret":"` + start.LoginSecret + `"}`
	if res, _ = l.post(t, PathLoginOIDCBack, callback, ""); res.StatusCode != http.StatusOK {
		t.Fatal("the first callback failed")
	}
	res, body = l.post(t, PathLoginOIDCBack, callback, "")
	if res.StatusCode == http.StatusOK {
		t.Fatalf("the same authorization response was accepted twice: %s", body)
	}
}

// Whoever sees the provider's redirect has the code and the state, and
// they alone do not finish the login: it takes the secret that only the
// caller who started it was given. Nor does a callback without it spend
// the login, so the operator who started it still can.
//
// The code and state used to be enough, and the PKCE verifier, which the
// server holds, gave no protection: a proxy, a browser log or a process on
// a loopback redirect port posted them first and was issued a token with
// the operator's roles (finding 63 of the 2026-12-10 audit).
func TestACallbackWithoutTheStartersSecretIsRefusedAndLeavesTheLogin(t *testing.T) {
	l, idp := oidcLab(t, nil)
	res, body := l.post(t, PathLoginOIDC, `{}`, "")
	var start AuthStartResponse
	if err := json.Unmarshal([]byte(body), &start); err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("starting a login answered %d: %s (%v)", res.StatusCode, body, err)
	}
	if len(start.LoginSecret) < 26 {
		t.Fatalf("the login secret is %q; want at least 128 random bits", start.LoginSecret)
	}
	idp.nonce = nonceFrom(t, start.URL)

	for name, secret := range map[string]string{"no secret": "", "a wrong secret": start.LoginSecret + "x"} {
		res, body = l.post(t, PathLoginOIDCBack,
			`{"code":"the-code","state":"`+start.State+`","login_secret":"`+secret+`"}`, "")
		if res.StatusCode != http.StatusUnauthorized {
			t.Errorf("a callback with %s answered %d: %s", name, res.StatusCode, body)
		}
	}

	res, body = l.post(t, PathLoginOIDCBack,
		`{"code":"the-code","state":"`+start.State+`","login_secret":"`+start.LoginSecret+`"}`, "")
	if res.StatusCode != http.StatusOK {
		t.Errorf("the starter's own callback, after the refused ones, answered %d: %s", res.StatusCode, body)
	}
}

// An unknown state is somebody guessing, and the answer is the same one
// every other login failure gets.
func TestAnUnknownStateIsRefused(t *testing.T) {
	l, _ := oidcLab(t, nil)
	res, _ := l.post(t, PathLoginOIDCBack, `{"code":"c","state":"never-issued"}`, "")
	if res.StatusCode != http.StatusUnauthorized {
		t.Errorf("an unknown state answered %d", res.StatusCode)
	}
}

// A CI job has no browser: it presents a token it already holds.
func TestATokenFromTheProviderIsAccepted(t *testing.T) {
	l, idp := oidcLab(t, nil)
	token := idp.mint(t)

	res, body := l.post(t, PathLoginOIDCToken, `{"token":"`+token+`"}`, "")
	if res.StatusCode != http.StatusOK {
		t.Fatalf("a provider token answered %d: %s", res.StatusCode, body)
	}
	var login LoginResponse
	_ = json.Unmarshal([]byte(body), &login)
	if login.Principal != "oidc:ed" {
		t.Errorf("the principal is %q", login.Principal)
	}
}

// "You authenticated, and none of your groups is mapped" is actionable
// where "access denied" is not.
func TestAnOperatorWithNoMappedGroupIsToldWhichGroupsTheyHave(t *testing.T) {
	l, idp := oidcLab(t, map[string][]string{"some-other-group": {"operator"}})
	idp.groups = []string{"platform", "oncall"}
	token := idp.mint(t)

	res, body := l.post(t, PathLoginOIDCToken, `{"token":"`+token+`"}`, "")
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("an unmapped operator answered %d: %s", res.StatusCode, body)
	}
	for _, want := range []string{"platform", "oncall", "mapped"} {
		if !strings.Contains(body, want) {
			t.Errorf("the answer does not mention %q: %s", want, body)
		}
	}
}

// A provider that expires a token in ten minutes has said something
// about how long it trusts the operator, and this service does not
// extend it.
func TestASessionDoesNotOutliveTheAssertion(t *testing.T) {
	l, idp := oidcLab(t, nil)
	l.server.TokenLifetime = 12 * time.Hour
	idp.expiry = time.Now().Add(10 * time.Minute)

	res, body := l.post(t, PathLoginOIDCToken, `{"token":"`+idp.mint(t)+`"}`, "")
	if res.StatusCode != http.StatusOK {
		t.Fatalf("the login answered %d: %s", res.StatusCode, body)
	}
	var login LoginResponse
	_ = json.Unmarshal([]byte(body), &login)
	expires, err := time.Parse(time.RFC3339, login.Expires)
	if err != nil {
		t.Fatal(err)
	}
	if expires.After(time.Now().Add(30 * time.Minute)) {
		t.Errorf("the session expires at %s, past the assertion it was made on", login.Expires)
	}
}

// A token past its expiry, and inside the verifier's clock skew, is
// refused here. It was issued a session of the full TokenLifetime,
// because the clamp to the assertion applied only to time still left
// (finding 31 of the 2026-12-10 audit, DIVERGENCE 5.906).
func TestAnExpiredAssertionInsideTheSkewIsRefused(t *testing.T) {
	l, idp := oidcLab(t, nil)
	l.server.TokenLifetime = 12 * time.Hour
	idp.expiry = time.Now().Add(-10 * time.Second)

	res, body := l.post(t, PathLoginOIDCToken, `{"token":"`+idp.mint(t)+`"}`, "")
	if res.StatusCode != http.StatusUnauthorized {
		t.Errorf("a token expired ten seconds ago answered %d: %s", res.StatusCode, body)
	}
}

// A service with no provider says so, rather than 500ing or accepting.
func TestOIDCEndpointsSayWhenThereIsNoProvider(t *testing.T) {
	l := newLab(t)
	for _, path := range []string{PathLoginOIDC, PathLoginOIDCBack, PathLoginOIDCToken} {
		res, body := l.post(t, path, `{}`, "")
		if res.StatusCode != http.StatusNotFound {
			t.Errorf("%s answered %d: %s", path, res.StatusCode, body)
		}
	}
}

// `eauth: oidc` on the password endpoint names where to go instead of
// being quietly authenticated against local accounts.
func TestEauthOIDCIsSentToTheRightEndpoint(t *testing.T) {
	l := newLab(t)
	res, body := l.post(t, PathLogin, `{"username":"ed","password":"hunter2","eauth":"oidc"}`, "")
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("eauth: oidc answered %d: %s", res.StatusCode, body)
	}
	if !strings.Contains(body, PathLoginOIDC) {
		t.Errorf("the answer does not say where to go: %s", body)
	}
	res, body = l.post(t, PathLogin, `{"username":"ed","password":"hunter2","eauth":"kerberos"}`, "")
	if res.StatusCode != http.StatusBadRequest || !strings.Contains(body, "`local`") {
		t.Errorf("an unknown backend answered %d: %s", res.StatusCode, body)
	}
}

func nonceFrom(t *testing.T, authURL string) string {
	t.Helper()
	_, query, ok := strings.Cut(authURL, "?")
	if !ok {
		t.Fatalf("no query in %s", authURL)
	}
	for _, pair := range strings.Split(query, "&") {
		if value, ok := strings.CutPrefix(pair, "nonce="); ok {
			return value
		}
	}
	t.Fatalf("no nonce in %s", authURL)
	return ""
}

// The logins in flight are bounded, because the endpoint that starts one
// is unauthenticated: past maxPendingLogins a new start is refused with
// 503 and said in the log, and the room comes back as the old ones
// expire. Unbounded, a flood grew the map without limit, and every start
// swept the whole of it under the lock all logins share. DIVERGENCE 5.230.
func TestOIDCLoginsInFlightAreBounded(t *testing.T) {
	l, _ := oidcLab(t, nil)
	now := time.Now()
	l.server.Now = func() time.Time { return now }

	// Filled from as many sources as it takes, since one source may hold
	// only maxPendingPerSource of them (DIVERGENCE 5.894).
	for i := 0; i < maxPendingLogins; i++ {
		source := fmt.Sprintf("198.51.%d.%d", i/maxPendingPerSource, i%maxPendingPerSource)
		if err := l.server.pending().put(&oidc.AuthRequest{State: fmt.Sprint("filler-", i), Created: time.Now()},
			"secret", source); err != nil {
			t.Fatalf("login %d of %d was refused: %v", i+1, maxPendingLogins, err)
		}
	}
	res, body := l.post(t, PathLoginOIDC, `{}`, "")
	if res.StatusCode != http.StatusServiceUnavailable || !strings.Contains(body, "too many logins") {
		t.Errorf("login %d answered %d: %s", maxPendingLogins+1, res.StatusCode, body)
	}

	// From the real clock, not from `now`: a pending login's Created is
	// the provider's time.Now(), not the server's clock, so a run slower
	// than a second -- the windows-2022 runner took 1.8 -- left the later
	// logins inside the window and 442 of them still pending.
	now = time.Now().Add(AuthStateTTL + time.Second)
	if res, body := l.post(t, PathLoginOIDC, `{}`, ""); res.StatusCode != http.StatusOK {
		t.Errorf("after the pending logins expired a new one was refused: %d %s", res.StatusCode, body)
	}
	if got := len(l.server.pending().byKey); got != 1 {
		t.Errorf("%d logins pending after the expired ones were swept, want 1", got)
	}
}

// The sweep works from the oldest login and stops at the first one still
// live, so a start costs the expired logins it removes rather than every
// login in flight -- and a login already taken is passed over, not
// mistaken for one still waiting.
func TestThePendingSweepStopsAtTheFirstLiveLogin(t *testing.T) {
	now := time.Now()
	p := newPendingAuth(func() time.Time { return now })
	put := func(state string, at time.Time) {
		t.Helper()
		if err := p.put(&oidc.AuthRequest{State: state, Created: at}, "secret", "192.0.2.1"); err != nil {
			t.Fatal(err)
		}
	}
	old := now.Add(-AuthStateTTL - time.Minute)
	put("old-1", old)
	put("old-2", old)
	put("taken", now)
	put("live", now)
	if p.take("taken", "secret") == nil {
		t.Fatal("a pending login could not be taken")
	}
	if p.take("taken", "secret") != nil {
		t.Error("a state was good twice")
	}
	if p.take("old-1", "secret") != nil {
		t.Error("an expired login was still answerable")
	}
	if _, ok := p.byKey["live"]; !ok || len(p.byKey) != 1 {
		t.Errorf("pending = %v, want only the live login", p.byKey)
	}
	// The taken login, already gone from the map, is dropped from the
	// order as the sweep passes it, and the sweep stops at "live".
	if len(p.order) != 1 || p.order[0] != "live" {
		t.Errorf("order = %v, want only the live login left", p.order)
	}
}

// One source may have maxPendingPerSource logins in flight, and no more:
// the table is shared, and one address used to be able to fill all of it
// and refuse every operator's login (finding 30 of the 2026-12-10 audit).
// Past its share a source is told 429, before the provider is asked, and
// another source still starts a login.
func TestOneSourceCannotHoldMoreThanItsShareOfPendingLogins(t *testing.T) {
	l, _ := oidcLab(t, nil)
	for i := 0; i < maxPendingPerSource; i++ {
		if res, body := l.post(t, PathLoginOIDC, `{}`, ""); res.StatusCode != http.StatusOK {
			t.Fatalf("login %d of %d from one source was refused: %d %s", i+1, maxPendingPerSource, res.StatusCode, body)
		}
	}
	res, body := l.post(t, PathLoginOIDC, `{}`, "")
	if res.StatusCode != http.StatusTooManyRequests || !strings.Contains(body, "from this address") {
		t.Errorf("login %d from one source answered %d: %s", maxPendingPerSource+1, res.StatusCode, body)
	}
	if got := len(l.server.pending().byKey); got != maxPendingPerSource {
		t.Errorf("%d logins pending, want %d: the refused one was held anyway", got, maxPendingPerSource)
	}
	if err := l.server.pending().allows("203.0.113.9"); err != nil {
		t.Errorf("another source was refused: %v", err)
	}

	// A login taken gives its source the room back.
	p := l.server.pending()
	var state string
	for k := range p.byKey {
		state = k
		break
	}
	p.mu.Lock()
	p.forget(state)
	p.mu.Unlock()
	if res, body := l.post(t, PathLoginOIDC, `{}`, ""); res.StatusCode != http.StatusOK {
		t.Errorf("a source below its share again was refused: %d %s", res.StatusCode, body)
	}
}

// One live login at the head, and logins started and finished behind it,
// leave the order list bounded. It grew by one a cycle, since take left
// each state in it for a sweep that stopped at the live head (finding 98
// of the 2026-12-10 audit, DIVERGENCE 5.971).
func TestStartedAndFinishedLoginsDoNotGrowThePendingOrder(t *testing.T) {
	now := time.Now()
	p := newPendingAuth(func() time.Time { return now })
	if err := p.put(&oidc.AuthRequest{State: "live", Created: now}, "secret", "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 10*maxPendingLogins; i++ {
		state := fmt.Sprintf("cycle-%d", i)
		if err := p.put(&oidc.AuthRequest{State: state, Created: now}, "secret", "192.0.2.1"); err != nil {
			t.Fatal(err)
		}
		if p.take(state, "secret") == nil {
			t.Fatalf("login %d could not be taken", i)
		}
	}
	if n := len(p.order); n > 2*maxPendingLogins {
		t.Errorf("after %d finished logins the order holds %d states, over twice the cap", 10*maxPendingLogins, n)
	}
	if p.take("live", "secret") == nil {
		t.Error("the live login at the head was lost to the compaction")
	}
}
