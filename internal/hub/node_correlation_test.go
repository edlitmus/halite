package hub

import (
	"context"
	"testing"

	"github.com/halostat/halostat/internal/transport"
)

// A chain a node names lands under the node, as its tag does, so that a
// node cannot post into a hub or webhook chain until that chain is over
// max_causality_depth; a chain already under the node stays as it is
// (finding 113 of the 2026-12-10 audit, DIVERGENCE 5.951).
func TestANodeNamesChainsOnlyInsideItsOwnNamespace(t *testing.T) {
	l := newLab(t).withJobs(t).withEvents(t)
	node := l.enrolled(t, "web1.example")
	for _, asked := range []string{"1042", "web1.example:1042"} {
		if _, err := node.SendEvent(context.Background(), transport.EventRequest{Tag: "deploy", Correlation: asked}); err != nil {
			t.Fatal(err)
		}
	}
	var got []string
	for _, e := range readEvents(t, l.operator(t, "ed"), nil) {
		if e.Node == "web1.example" && e.Correlation != "" {
			got = append(got, e.Correlation)
		}
	}
	if len(got) != 2 || got[0] != "web1.example:1042" || got[1] != "web1.example:1042" {
		t.Errorf("the node's chains landed as %q, want both web1.example:1042", got)
	}
}
