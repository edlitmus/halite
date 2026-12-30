package api

import (
	"fmt"
	"strings"
	"testing"
)

// A path the mux redirects to its canonical form is not a route either.
// routeOf kept everything after a known prefix, so a `..` path with a
// random segment was a new series per request, without a token (finding
// 121 of the 2026-12-10 audit, DIVERGENCE 5.966).
func TestAnUncleanPathIsNotARouteLabel(t *testing.T) {
	l, _ := executeLab(t, metricsPolicy)
	token := l.login(t, "ed", "hunter2").Token
	for i := 0; i < 5; i++ {
		l.get(t, fmt.Sprintf("%sa/scan%d/../../x", PathJob, i), "")
		l.get(t, fmt.Sprintf("%sa/scan%d/../../b", PathNode, i), "")
	}

	_, body := l.get(t, PathMetrics, token)
	if strings.Contains(body, "scan") {
		t.Errorf("a redirected path became a route label:\n%s", section(body, "halostat_api_requests_total"))
	}
	if !strings.Contains(body, `route="`+unmatchedRoute+`"`) {
		t.Errorf("the redirected requests were not counted as unmatched:\n%s", section(body, "halostat_api_requests_total"))
	}
}
