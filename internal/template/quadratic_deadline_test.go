package template

import (
	"strings"
	"testing"
	"time"
)

// unique and the set filters compare every item with every other, and
// nothing in those loops read the clock: a hundred thousand distinct
// items is five billion comparisons, which ran far past the render
// deadline (finding 56 of the 2026-12-10 audit, DIVERGENCE 5.897).
func TestQuadraticFiltersStopAtTheRenderDeadline(t *testing.T) {
	opts := DefaultOptions()
	opts.Timeout = 300 * time.Millisecond
	e := NewEnvironment(nil, opts)
	for _, src := range []string{
		"{{ range(100000) | list | unique | length }}",
		"{{ range(100000) | list | union(range(100000, 200000) | list) | length }}",
		"{{ range(100000) | list | difference(range(100000, 200000) | list) | length }}",
	} {
		start := time.Now()
		_, err := e.RenderString(src, "t", nil)
		took := time.Since(start)
		if err == nil || !strings.Contains(err.Error(), "deadline") {
			t.Errorf("%s: want the deadline, got %v after %v", src, err, took)
		}
		if took > 5*time.Second {
			t.Errorf("%s took %v under a 300ms deadline", src, took)
		}
	}
}
