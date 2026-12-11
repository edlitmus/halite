package hub

import (
	"context"
	"strings"
	"testing"
)

const twoIndependentSteps = `
first:
  salt.function:
    - name: test.ping
    - tgt: '*'

second:
  salt.function:
    - name: test.ping
    - tgt: '*'
`

// **An orchestration sends nothing while its hub is stopping** (issue
// 999, DIVERGENCE 5.818): neither step requires the other, so neither was
// held back by the other's failure.
func TestAnOrchestrationSendsNothingWhileTheHubIsStopping(t *testing.T) {
	l := orchLab(t, map[string]string{"deploy.sls": twoIndependentSteps})
	stopped, stop := context.WithCancel(context.Background())
	stop()
	l.server.Context = stopped

	run, err := l.server.Orchestrate(context.Background(), OrchRequest{Principal: "cert:CN=ed", SLS: []string{"deploy"}})
	if err != nil {
		t.Fatal(err)
	}
	if run.State != OrchFailed {
		t.Errorf("the run is %q, want failed", run.State)
	}
	for _, id := range []string{"first", "second"} {
		if comment := stepByID(t, run, id).Comment; !strings.Contains(comment, "hub is stopping") {
			t.Errorf("step %s says %q", id, comment)
		}
	}
	if jobs, err := l.server.Jobs.List(10); err != nil || len(jobs) != 0 {
		t.Errorf("the stopping hub dispatched %d job(s) (%v)", len(jobs), err)
	}
}
