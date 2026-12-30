package rendersandbox

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/halostat/halostat/internal/render"
)

// **The child draws what the parent would, and is never given the key.**
// The key is the node's (DIVERGENCE 5.799); the child is the unprivileged
// process SPEC 25.4 gives the cached tree and nothing else. So the parent
// derives the file's seed and sends that, and a render through the
// sandbox draws exactly what the same render in-process draws. Before the
// seed crossed the frame, the child -- which has no key -- would have
// drawn from crypto/rand, and every sandboxed template's draws would have
// changed on every run.
func TestTheChildDrawsWhatTheParentWouldWithoutTheKey(t *testing.T) {
	key := []byte("the node's own template key, 32b")
	render.UseRandomKey(key)
	t.Cleanup(func() { render.UseRandomKey(nil) })

	opts := render.Options{File: "web.sls", NodeID: "node1"}
	wire, err := encodeOptions(opts, newFiles())
	if err != nil {
		t.Fatal(err)
	}
	if wire.RandomSeed == "" || wire.RandomSeed != opts.TemplateRandomSeed() {
		t.Fatalf("the frame carries seed %q; the parent derives %q", wire.RandomSeed, opts.TemplateRandomSeed())
	}
	body, _ := json.Marshal(wire)
	for _, leak := range []string{string(key), hex.EncodeToString(key)} {
		if strings.Contains(string(body), leak) {
			t.Errorf("the render request carries the key:\n%s", body)
		}
	}

	src := []byte("v: {{ range(1000000) | random }}\nh: {{ 'x' | random_hash }}\n")
	direct, err := render.Render(src, opts)
	if err != nil {
		t.Fatal(err)
	}
	s := newTestSandbox(t)
	viaChild, err := s.Render(src, opts)
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(direct.Value) != fmt.Sprint(viaChild.Value) {
		t.Errorf("in-process drew %v, the sandbox %v", direct.Value, viaChild.Value)
	}
}
