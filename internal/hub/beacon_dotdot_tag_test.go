package hub

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/beacon"
	"github.com/halostat/halostat/internal/exec"
	"github.com/halostat/halostat/internal/transport"
	"github.com/halostat/halostat/internal/value"
)

// `v1..2.txt` is an ordinary file name, and the bus refuses a tag holding
// `..`. The hub answered 400, which the node takes as permanent, so the
// event was logged and lost. Run through the real beacon, the real engine
// and the real hub, because the defect is the two not agreeing.
func TestAFileNameWithTwoDotsStillReachesTheBus(t *testing.T) {
	watched := filepath.ToSlash(filepath.Join(t.TempDir(), "v1..2.txt"))
	if err := os.WriteFile(watched, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	instances, err := beacon.Parse(value.MapOf("filechanges", []any{
		value.MapOf("files", []any{watched}),
	}))
	if err != nil {
		t.Fatal(err)
	}

	l := newLab(t).withJobs(t).withEvents(t)
	node := l.enrolled(t, "web1.example")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	sent := make(chan error, 8)
	engine := &beacon.Engine{
		Registry:  beacon.New(),
		Instances: instances,
		Context:   func() *exec.Context { return &exec.Context{Ctx: ctx} },
		Send: func(tag string, data map[string]any) error {
			raw, err := json.Marshal(data)
			if err == nil {
				_, err = node.SendEvent(ctx, transport.EventRequest{Tag: tag, Data: raw})
			}
			sent <- err
			return err
		},
	}
	go engine.Run(ctx)

	select {
	case err := <-sent:
		if err != nil {
			t.Fatalf("the hub refused the event: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("the beacon sent nothing")
	}
	events := readEvents(t, l.operator(t, "ed"), []string{"halostat/beacon/web1.example/filechanges/**"})
	if len(events) != 1 {
		t.Fatalf("%d events on the bus, want 1: %v", len(events), tagsOf(events))
	}
	if !strings.HasSuffix(events[0].Tag, "/v1__2.txt") {
		t.Errorf("the tag is %q, want it to end /v1__2.txt", events[0].Tag)
	}
	if got := events[0].Data["path"]; got != watched {
		t.Errorf("path is %v, want the name unaltered, %s", got, watched)
	}
}
