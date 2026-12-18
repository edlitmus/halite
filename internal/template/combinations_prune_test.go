package template

import (
	"testing"
	"time"
)

// combinations of 58 out of 60 items is 1,770 results, and the walk
// explored every subset to find them, about 2^60 steps that neither the
// deadline nor the iteration limit saw (finding 55 of the 2026-12-10
// audit, DIVERGENCE 5.896).
func TestCombinationsNearTheFullLengthAnswerPromptly(t *testing.T) {
	e := NewEnvironment(nil, DefaultOptions())
	start := time.Now()
	res, err := e.RenderString("{{ range(60) | combinations(58) | list | length }}", "t", nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Output != "1770" {
		t.Errorf("combinations(58) of 60 items gave %q, want 1770", res.Output)
	}
	if took := time.Since(start); took > 5*time.Second {
		t.Errorf("combinations(58) of 60 items took %v", took)
	}
}
