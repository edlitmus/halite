package template

import (
	"testing"
	"time"
)

// A value of shared lists of empty strings: a thousand lists, each the
// same list of a thousand, each the same list of a thousand empty
// strings. That is a billion items, and they counted as nothing, so the
// walk visited every one without the bound moving (finding 91 of the
// 2026-12-10 audit, DIVERGENCE 5.899).
func TestSharedEmptyStringsAreRefusedWithinTheByteBound(t *testing.T) {
	level := func(item any) []any {
		l := make([]any, 1000)
		for i := range l {
			l[i] = item
		}
		return l
	}
	v := level(level(level("")))
	start := time.Now()
	_, err := measureValue(v, 1<<20)
	took := time.Since(start)
	if err == nil {
		t.Error("a billion empty strings measured within a megabyte")
	}
	if took > 2*time.Second {
		t.Errorf("measuring took %v", took)
	}
}
