package gitfs

import (
	"context"
	"strings"
	"testing"
)

// Every branch is an environment and each may unpack to MaxArchiveBytes,
// so a remote somebody could push branches to filled the hub's disk a
// branch at a time. The trees one update serves are bounded together,
// and a tree already on disk from an earlier update counts as much as a
// new one, because it is held all the same (finding 76 of the
// 2026-12-10 audit, DIVERGENCE 5.904).
func TestTheTreesServedTogetherAreBounded(t *testing.T) {
	saved := MaxServedBytes
	MaxServedBytes = 2500
	t.Cleanup(func() { MaxServedBytes = saved })

	r := newRepo(t)
	r.write("top.sls", strings.Repeat("#", 1000)+"\n")
	r.commit("initial")
	for _, name := range []string{"b1", "b2", "b3"} {
		r.git("checkout", "--quiet", "-b", name, "main")
		r.write(name+".sls", strings.Repeat("#", 10)+"\n")
		r.commit(name)
	}
	r.git("checkout", "--quiet", "main")

	b := backendFor(t, r, nil)
	for pass := 1; pass <= 2; pass++ {
		_ = b.Update(context.Background())
		served := 0
		for _, dirs := range b.Roots() {
			served += len(dirs)
		}
		// Four refs of about 1 KB each against 2,500 bytes: two fit.
		if served != 2 {
			t.Errorf("update %d served %d trees under a total of 2,500 bytes, want 2: %v", pass, served, b.Roots())
		}
		if got := b.Refusals()[RefusedMaterialise]; got != 2 {
			t.Errorf("update %d refused %d refs for size, want 2: %v", pass, got, b.Refusals())
		}
	}
}
