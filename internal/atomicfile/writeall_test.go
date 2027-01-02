package atomicfile

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
)

// recordSteps sets traceStep for the length of the test and returns what it
// saw, as "step path" strings in order.
func recordSteps(t *testing.T) func() []string {
	t.Helper()
	var mu sync.Mutex
	var steps []string
	traceStep = func(step, path string) {
		mu.Lock()
		steps = append(steps, step+" "+filepath.Base(path))
		mu.Unlock()
	}
	t.Cleanup(func() { traceStep = nil })
	return func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), steps...)
	}
}

// between is the steps other than renames that came between the first
// rename and the last.
func between(steps []string) []string {
	first, last := -1, -1
	for i, s := range steps {
		if strings.HasPrefix(s, "rename ") {
			if first < 0 {
				first = i
			}
			last = i
		}
	}
	if first < 0 || first == last {
		return nil
	}
	var out []string
	for _, s := range steps[first+1 : last] {
		if !strings.HasPrefix(s, "rename ") {
			out = append(out, s)
		}
	}
	return out
}

// A certificate and its key replaced together are renamed back to back:
// every file is written and fsynced first, and nothing slow -- no fsync of a
// file or a directory -- sits between the first rename and the last. That
// gap is what a reader of the pair has to wait out, and on CI's FreeBSD race
// leg the old one, a whole synced write long, outlasted the second loadPair
// gives it (DIVERGENCE 5.866.1).
//
// The count of steps and not a time, because a wall-clock bound on a loaded
// runner is a test that flakes; what made the old gap long was the fsyncs
// inside it, and those are countable.
func TestAPairIsRenamedWithNoFsyncBetweenTheRenames(t *testing.T) {
	dir := t.TempDir()
	other := t.TempDir()
	key, cert, extra := filepath.Join(dir, "op.key"), filepath.Join(dir, "op.crt"), filepath.Join(other, "op.pq.crt")
	for _, p := range []string{key, cert, extra} {
		if err := os.WriteFile(p, []byte("old"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	steps := recordSteps(t)

	err := WriteAll(
		File{Path: key, Data: []byte("new key"), Mode: 0o600},
		File{Path: cert, Data: []byte("new cert"), Mode: 0o644},
		File{Path: extra, Data: []byte("new pq cert"), Mode: 0o644},
	)
	if err != nil {
		t.Fatal(err)
	}

	want := []string{
		"sync op.key", "sync op.crt", "sync op.pq.crt",
		"rename op.key", "rename op.crt", "rename op.pq.crt",
		"dirsync " + filepath.Base(dir), "dirsync " + filepath.Base(other),
	}
	if got := steps(); !reflect.DeepEqual(got, want) {
		t.Errorf("the steps were\n\t%v\nwant\n\t%v", got, want)
	}
	if slow := between(steps()); len(slow) > 0 {
		t.Errorf("between the first rename and the last: %v", slow)
	}
	for p, body := range map[string]string{key: "new key", cert: "new cert", extra: "new pq cert"} {
		if b, err := Read(p); err != nil || string(b) != body {
			t.Errorf("%s reads %q, %v; want %q", p, b, err, body)
		}
	}
	assertOnly(t, dir, "op.crt", "op.key")
}

// The sequence WriteAll replaced, two Writes one after the other, had a
// directory fsync and a file fsync between the renames. Kept as a test so
// that the claim in 5.866.1 about what the old gap held is one somebody ran.
func TestTwoWritesLeaveFsyncsBetweenTheRenames(t *testing.T) {
	dir := t.TempDir()
	key, cert := filepath.Join(dir, "op.key"), filepath.Join(dir, "op.crt")
	steps := recordSteps(t)

	if err := Write(key, []byte("k"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Write(cert, []byte("c"), 0o644); err != nil {
		t.Fatal(err)
	}

	want := []string{"dirsync " + filepath.Base(dir), "sync op.crt"}
	if got := between(steps()); !reflect.DeepEqual(got, want) {
		t.Errorf("between the renames of two Writes: %v, want %v", got, want)
	}
}

// A preparation that fails replaces nothing: the file before it, already
// written and synced, is not renamed, and no temporary file is left.
func TestAFailedPreparationReplacesNoFile(t *testing.T) {
	dir := t.TempDir()
	key, cert := filepath.Join(dir, "op.key"), filepath.Join(dir, "op.crt")
	for _, p := range []string{key, cert} {
		if err := os.WriteFile(p, []byte("old"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	refused := errors.New("refused")

	err := WriteAll(
		File{Path: key, Data: []byte("new"), Mode: 0o600},
		File{Path: cert, Data: []byte("new"), Mode: 0o644, Prepare: func(*os.File) error { return refused }},
	)

	if !errors.Is(err, refused) {
		t.Fatalf("WriteAll = %v, want the preparation's error", err)
	}
	var partial *PartialReplaceError
	if errors.As(err, &partial) {
		t.Errorf("a failed preparation reported a partial replace: %v", err)
	}
	for _, p := range []string{key, cert} {
		if b, _ := os.ReadFile(p); string(b) != "old" {
			t.Errorf("%s reads %q after a failed preparation, want the old contents", p, b)
		}
	}
	assertOnly(t, dir, "op.crt", "op.key")
}

// A rename that fails after another has landed cannot be undone, and the
// error says which files were replaced and which were not, rather than
// pretending to a rollback. The destination that refuses is a directory
// with something in it, which no rename replaces on any platform.
func TestARenameFailingPartwaySaysWhatWasReplaced(t *testing.T) {
	dir := t.TempDir()
	key, cert := filepath.Join(dir, "op.key"), filepath.Join(dir, "op.crt")
	if err := os.WriteFile(key, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(cert, "occupied"), 0o700); err != nil {
		t.Fatal(err)
	}

	err := WriteAll(
		File{Path: key, Data: []byte("new"), Mode: 0o600},
		File{Path: cert, Data: []byte("new"), Mode: 0o644},
	)

	var partial *PartialReplaceError
	if !errors.As(err, &partial) {
		t.Fatalf("WriteAll = %v, want a *PartialReplaceError", err)
	}
	if !reflect.DeepEqual(partial.Replaced, []string{key}) || !reflect.DeepEqual(partial.NotReplaced, []string{cert}) {
		t.Errorf("replaced %v, not %v; want [%s] and [%s]", partial.Replaced, partial.NotReplaced, key, cert)
	}
	if b, _ := os.ReadFile(key); string(b) != "new" {
		t.Errorf("the key reads %q: a replace that landed was undone", b)
	}
	assertOnly(t, dir, "op.crt", "op.key")

	// The same refusal at the first rename replaced nothing, and is a
	// plain error: only a partial replace is a PartialReplaceError.
	err = WriteAll(
		File{Path: cert, Data: []byte("new"), Mode: 0o644},
		File{Path: key, Data: []byte("newer"), Mode: 0o600},
	)
	if err == nil || errors.As(err, &partial) {
		t.Fatalf("WriteAll = %v, want a plain error", err)
	}
	if b, _ := os.ReadFile(key); string(b) != "new" {
		t.Errorf("the key reads %q after the first rename failed", b)
	}
	assertOnly(t, dir, "op.crt", "op.key")
}

// A WriteAll holds one slot of MaxConcurrentWrites for all its files, so
// that MaxConcurrentWrites of them at once cannot each hold one slot and
// wait for a second.
func TestWriteAllsFillingEverySlotDoNotWaitOnEachOther(t *testing.T) {
	dir := t.TempDir()
	var wg sync.WaitGroup
	errs := make(chan error, MaxConcurrentWrites+1)
	for i := 0; i <= MaxConcurrentWrites; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			base := filepath.Join(dir, fmt.Sprintf("p%d", i))
			errs <- WriteAll(
				File{Path: base + ".key", Data: []byte("k"), Mode: 0o600},
				File{Path: base + ".crt", Data: []byte("c"), Mode: 0o644},
			)
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
}
