package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/config"
	"github.com/halostat/halostat/internal/exec"
	"github.com/halostat/halostat/internal/fileserver"
	"github.com/halostat/halostat/internal/job"
)

// sizesSeen records the size each filechanges event gives for each file.
type sizesSeen struct {
	mu     sync.Mutex
	byFile map[string][]int64
}

func (s *sizesSeen) Send(tag string, data map[string]any) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	path, _ := data["path"].(string)
	size, _ := data["size"].(int64)
	s.byFile[filepath.Base(path)] = append(s.byFile[filepath.Base(path)], size)
	return nil
}

func (s *sizesSeen) has(file string, size int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, seen := range s.byFile[file] {
		if seen == int64(size) {
			return true
		}
	}
	return false
}

func (s *sizesSeen) over(file string, size int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.byFile[file]) > 0 && slices.Max(s.byFile[file]) > size
}

func (s *sizesSeen) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return fmt.Sprint(s.byFile)
}

// A state job of the node's own rewrites a watched file, with the beacon
// engine this node starts: DIVERGENCE's entry for issue 1276. Each writer
// leaves a file of its own size, which is how an event says whose edit it
// saw.
func TestAStateJobsOwnEditIsNotReportedAndAHandEditBeforeItIs(t *testing.T) {
	const original, byHand, byTheRun = 10, 20, 30
	n := nodeWithTwoSLS(t)
	root := t.TempDir()
	managed, other := filepath.Join(root, "managed"), filepath.Join(root, "other")
	write := func(path string, size int) {
		t.Helper()
		if err := os.WriteFile(path, []byte(strings.Repeat("x", size)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(managed, original)
	write(other, original)

	states := t.TempDir()
	if err := os.WriteFile(filepath.Join(states, "motd.sls"), []byte("motd:\n  file.managed:\n    - name: '"+
		filepath.ToSlash(managed)+"'\n    - contents: "+strings.Repeat("x", byTheRun-1)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	n.files = fileserver.NewFetcher(fileserver.NewRoots(map[string][]string{"base": {states}}))

	cfg, err := config.Load(config.Node, config.LoadOptions{Path: writeConfig(t, root,
		"state_dir: "+filepath.ToSlash(root)+"\nbeacon_tick: 10ms\nbeacons:\n  filechanges:\n"+
			"    - files:\n        - '"+filepath.ToSlash(managed)+"'\n        - '"+filepath.ToSlash(other)+"'\n"+
			"    - interval: 3600\n    - coalesce_window: 1ms\n    - onchangeonly: True\n    - disable_during_state_run: True\n")})
	if err != nil {
		t.Fatal(err)
	}
	seen := &sizesSeen{byFile: map[string][]int64{}}
	n.cfg, n.root, n.events = cfg, root, seen
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	n.startBeacons(ctx)
	eventually := func(what string, ok func() bool) {
		t.Helper()
		for deadline := time.Now().Add(20 * time.Second); !ok(); time.Sleep(10 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("%s; events: %v", what, seen)
			}
		}
	}
	eventually("the first reading was not reported", func() bool { return seen.has("other", original) })

	write(managed, byHand)
	ret := n.executeJob(&job.Job{JID: "20261226T1", Fun: "state.apply", Arg: []string{"motd"}})
	if !ret.Success {
		t.Fatalf("the state job failed: %s", ret.Return)
	}
	if info, err := os.Stat(managed); err != nil || info.Size() != byTheRun {
		t.Fatalf("the run did not write the file: %v %v", info, err)
	}

	// The interval is an hour, so the baseline is taken only because the
	// node says the run ended, and an edit after it is seen only because
	// the node says another is starting. One made before the baseline is
	// taken for the run's, so it is made again until one is seen: that
	// reading compared both files.
	size := byTheRun
	eventually("no edit after the run was reported", func() bool {
		size++
		write(other, size)
		n.executeJob(&job.Job{JID: job.ID(fmt.Sprintf("20261226T%d", size)), Fun: "state.show_top"})
		return seen.over("other", byTheRun)
	})

	if !seen.has("managed", byHand) {
		t.Errorf("the hand edit before the run was not reported: %v", seen)
	}
	if seen.has("managed", byTheRun) {
		t.Errorf("the run's own edit was reported: %v", seen)
	}
}

// runningWhenTold records what the node says of itself as it tells the
// beacons of a run.
type runningWhenTold struct {
	exec.BeaconControl
	node            *node
	starting, ended []bool
}

func (r *runningWhenTold) StateRunStarting() { r.starting = append(r.starting, r.node.stateRunning()) }
func (r *runningWhenTold) StateRunEnded()    { r.ended = append(r.ended, r.node.stateRunning()) }

// Told of a start before the node counts the run, the engine could begin
// a poll that reads the run's edit as anybody's.
func TestTheNodeCountsAStateRunBeforeItTellsTheBeacons(t *testing.T) {
	n := nodeWithTwoSLS(t)
	told := &runningWhenTold{node: n}
	n.beacons = told

	n.executeJob(&job.Job{JID: "20261226T1", Fun: "state.apply"})

	if !slices.Equal(told.starting, []bool{true}) || !slices.Equal(told.ended, []bool{false}) {
		t.Errorf("a run in progress as told of its start: %v, of its end: %v; want [true] and [false]", told.starting, told.ended)
	}
}
