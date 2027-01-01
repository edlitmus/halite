package hub

import (
	"strings"
	"testing"

	"github.com/halostat/halostat/internal/fileserver"
	"github.com/halostat/halostat/internal/transport"
)

// A hub with no file_roots answers, and says so. The node read the 503 as
// a load balancer in front of a stopped hub, and logged that the hub could
// not be reached on every job (issue 1297). Through the real hub and the
// node's own Remote, because the defect was the two disagreeing.
func TestAHubServingNoFilesIsAnAnswerNotAnOutage(t *testing.T) {
	l := newLab(t)
	node := l.enrolled(t, "web1.example")

	var warned []string
	remote := fileserver.NewRemote(node, t.TempDir(), nil)
	remote.Unreachable = transport.Unreachable
	remote.Warn = func(msg string, _ ...any) { warned = append(warned, msg) }

	_, err := remote.ManifestFor("base", "")
	if err == nil {
		t.Fatal("a hub with no file_roots listed a tree")
	}
	if code := transport.CodeOf(err); code != transport.CodeNoFiles {
		t.Errorf("the hub answered with code %q, want %q: %v", code, transport.CodeNoFiles, err)
	}
	if transport.Unreachable(err) {
		t.Errorf("a hub saying it serves no files was taken for an outage: %v", err)
	}
	for _, msg := range warned {
		if strings.Contains(msg, "cannot be reached") {
			t.Errorf("the node logged %q for a hub that answered", msg)
		}
	}
}
