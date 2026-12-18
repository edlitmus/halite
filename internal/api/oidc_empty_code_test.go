package api

import (
	"encoding/json"
	"net/http"
	"testing"
)

// A callback with no code is refused without spending the login it names,
// so the starter can still finish it, and a start and an empty-code
// callback repeated no longer churn the pending table (finding 98 of the
// 2026-12-10 audit, DIVERGENCE 5.976).
func TestAnEmptyCodeCallbackLeavesTheLoginPending(t *testing.T) {
	l, idp := oidcLab(t, nil)
	res, body := l.post(t, PathLoginOIDC, `{}`, "")
	var start AuthStartResponse
	if err := json.Unmarshal([]byte(body), &start); err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("starting a login answered %d: %s (%v)", res.StatusCode, body, err)
	}
	idp.nonce = nonceFrom(t, start.URL)

	res, body = l.post(t, PathLoginOIDCBack,
		`{"code":"","state":"`+start.State+`","login_secret":"`+start.LoginSecret+`"}`, "")
	if res.StatusCode != http.StatusUnauthorized {
		t.Errorf("a callback with no code answered %d: %s", res.StatusCode, body)
	}
	if got := len(l.server.pending().byKey); got != 1 {
		t.Errorf("%d logins pending after an empty-code callback, want the one still there", got)
	}

	res, body = l.post(t, PathLoginOIDCBack,
		`{"code":"the-code","state":"`+start.State+`","login_secret":"`+start.LoginSecret+`"}`, "")
	if res.StatusCode != http.StatusOK {
		t.Errorf("the starter's callback after an empty-code one answered %d: %s", res.StatusCode, body)
	}
}
