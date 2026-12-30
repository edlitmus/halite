package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/halostat/halostat/internal/builtin"
	"github.com/halostat/halostat/internal/policy"
)

// The example policies' `readonly` role grants no function that changes
// a node. Its `grains.*` granted grains.set, which writes a grain the
// pillar top file may target on, so a principal the example calls
// read-only moved which pillar a node was compiled (finding 26 of the
// 2026-12-10 audit, DIVERGENCE 5.915).
func TestTheExampleReadonlyRoleGrantsNothingThatChangesANode(t *testing.T) {
	exec := builtin.New().Exec.Signatures()
	for _, rel := range []string{
		"contrib/examples/policy.yaml",
		"contrib/examples/handbook/security/policy.yaml",
	} {
		path := filepath.Join("..", "..", rel)
		src, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		p, _, err := policy.Load(src, path)
		if err != nil {
			t.Fatal(err)
		}
		applyCatalog(p)
		granted := 0
		for _, name := range exec.Names() {
			sig, _ := exec.Lookup(name)
			d := p.AuthorizeAs(policy.Request{Principal: "cert:CN=reader", Target: "web1.prod", Fun: name},
				[]string{"readonly"})
			if !d.Allowed {
				continue
			}
			granted++
			if sig.Mutates {
				t.Errorf("%s: readonly grants %s, which changes the node", rel, name)
			}
		}
		if granted == 0 {
			t.Errorf("%s: readonly grants nothing, so this test checked nothing", rel)
		}
	}
}
