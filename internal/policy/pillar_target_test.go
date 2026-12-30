package policy

import (
	"strings"
	"testing"

	"github.com/halostat/halostat/internal/target"
)

// **A target that matches on pillar needs the grant reading pillar
// does.** Which nodes `I@db:password:h*` matches says what their pillar
// holds, and the hub compiles every candidate's pillar to answer it, so
// a role granting `test.ping` on `*` and no pillar was a pillar reader
// one prefix at a time. DIVERGENCE 5.839.
//
// Each principal is held to one rule, so a decision can only have come
// from it: `star` has every wildcard and no named reader; `pinger` has
// `test.ping` alone; `named` names `pillar.get`; `runner` names the
// `pillar.show_pillar` runner; `scoped` names `pillar.get` on `web*`,
// which does not cover a pillar target at all.
func TestAPillarTargetNeedsAPillarGrant(t *testing.T) {
	p, _, err := Load([]byte(`
roles:
  star:
    - target: '*'
      functions: ['*']
      runners: ['*']
  pinger:
    - target: '*'
      functions: ['test.ping']
  named:
    - target: '*'
      functions: ['test.ping', 'pillar.get']
  runner:
    - target: '*'
      functions: ['test.ping']
    - target: '*'
      runners: ['pillar.show_pillar']
  scoped:
    - target: '*'
      functions: ['test.ping']
    - target: 'web*'
      functions: ['pillar.get']
bindings:
  - principal: 'cert:CN=star'
    roles: [star]
  - principal: 'cert:CN=pinger'
    roles: [pinger]
  - principal: 'cert:CN=named'
    roles: [named]
  - principal: 'cert:CN=runner'
    roles: [runner]
  - principal: 'cert:CN=scoped'
    roles: [scoped]
`), "policy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	catalogued(p)
	p.Nodegroups = target.Nodegroups{
		"secretive": "I@db:password:h*",
		"plain":     "web*",
	}

	pillarTargets := []struct{ kind, expr string }{
		{"I", "db:password:h*"},
		{"J", "db:password:^h"},
		{"C", "* and I@db:password:h*"},
		{"C", "* and not J@db:password:^h"},
		{"C", "N@secretive"},
		{"N", "secretive"},
	}
	for _, who := range []string{"star", "pinger", "scoped"} {
		for _, tg := range pillarTargets {
			d := p.Authorize(Request{Principal: "cert:CN=" + who, Fun: "test.ping",
				TargetKind: tg.kind, Target: tg.expr})
			if d.Allowed {
				t.Errorf("%s: test.ping against %s@%q was allowed", who, tg.kind, tg.expr)
			} else if !strings.Contains(d.Reason, "matches on pillar") {
				t.Errorf("%s: %s@%q refused for another reason: %s", who, tg.kind, tg.expr, d.Reason)
			}
		}
	}
	for _, who := range []string{"named", "runner"} {
		for _, tg := range pillarTargets {
			d := p.Authorize(Request{Principal: "cert:CN=" + who, Fun: "test.ping",
				TargetKind: tg.kind, Target: tg.expr})
			if !d.Allowed {
				t.Errorf("%s: test.ping against %s@%q was refused: %s", who, tg.kind, tg.expr, d.Reason)
			}
		}
	}

	// Nothing else changes: a grain target, a compound without a pillar
	// term and a nodegroup that expands to none are the pinger's as they
	// were.
	for _, tg := range []struct{ kind, expr string }{
		{"G", "os:FreeBSD"},
		{"C", "G@os:FreeBSD and web*"},
		{"C", "N@plain"},
		{"", "*"},
	} {
		d := p.Authorize(Request{Principal: "cert:CN=pinger", Fun: "test.ping",
			TargetKind: tg.kind, Target: tg.expr})
		if !d.Allowed {
			t.Errorf("pinger: %s@%q was refused: %s", tg.kind, tg.expr, d.Reason)
		}
	}

	// Without the table -- halostat-api's policy -- a nodegroup cannot be
	// expanded and is not refused on this ground; the hub, which has the
	// table, is. The direct pillar forms need no table.
	p.Nodegroups = nil
	if d := p.Authorize(Request{Principal: "cert:CN=pinger", Fun: "test.ping",
		TargetKind: "C", Target: "N@secretive"}); !d.Allowed {
		t.Errorf("with no nodegroup table, N@secretive was refused: %s", d.Reason)
	}
	if d := p.Authorize(Request{Principal: "cert:CN=pinger", Fun: "test.ping",
		TargetKind: "I", Target: "db:password:h*"}); d.Allowed {
		t.Error("with no nodegroup table, I@ was allowed")
	}
}
