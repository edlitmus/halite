package main

import (
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/atomicfile"
	"github.com/halostat/halostat/internal/cli"
	"github.com/halostat/halostat/internal/pki"
)

// Re-running `keys operator create <name>` is how an operator certificate is
// renewed, and the pair it replaces may be in use: an operator command
// started at that moment loads it. The command wrote the key and then the
// certificate as two plain writes, so a reader could find either file empty
// or half written, or a new key beside the old certificate. A reader looping
// through 200 re-issues failed 227 of 5,187 loads (DIVERGENCE 5.745).
//
// Two things are held here, separately, because they are fixed in two
// places. Each file, read on its own, is always a whole PEM block: the
// writer replaces it by rename. And loadPair, which every operator command
// goes through, never fails: a key and certificate that do not match are
// read again, because between the two renames that is what a reader sees.
// DIVERGENCE 5.866.
func TestOperatorReissueIsNeverSeenHalfDone(t *testing.T) {
	if testing.Short() {
		t.Skip("re-issues an operator certificate sixty times in subprocesses")
	}
	root := t.TempDir()
	pkiDir := filepath.Join(root, "pki")
	files := pki.RoleFiles(pkiDir, pki.RoleHub)
	if _, err := files.CreateCA(pki.ECDSAP384, "test CA", 10*365*24*time.Hour); err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(root, "hub.yaml")
	body := fmt.Sprintf("pki_dir: %s\nstate_dir: %s\ncache_dir: %s\n",
		pkiDir, filepath.Join(root, "state"), filepath.Join(root, "cache"))
	if err := os.WriteFile(config, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	create := []string{"keys", "operator", "create", "ed", "--config", config}
	if res := run(t, create...); res.code != 0 {
		t.Fatalf("operator create: exited %d: %s", res.code, res.stderr)
	}
	certPath := files.Path("operator-ed.crt")
	keyPath := files.Path("operator-ed.key")

	// The torn reads above are caught by sampling, and a writer put back
	// to writing in place was caught in four runs of five. This is the
	// deterministic half: a file replaced by rename is a new file, and one
	// written in place is the same file truncated.
	//
	// The originals are held open until the end, not only stat'ed. The
	// first version compared a stored stat with the file at the end, and
	// on ubuntu-24.04 the certificate after 60 renames had the original's
	// inode number: ext4 handed the freed inode back to a later temporary
	// file, so a rename looked like a write in place. An open file's inode
	// is not freed, so it cannot be handed out again.
	//
	// Not on Windows, where os.SameFile on a stored stat is resolved from
	// its path again (certreload's comment), and a plain open file does
	// not share delete, so holding it would fight the rename it watches.
	held := map[string]*os.File{}
	if runtime.GOOS != "windows" {
		for _, p := range []string{certPath, keyPath} {
			f, err := os.Open(p)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { f.Close() })
			held[p] = f
		}
	}

	const reissues = 60
	var done atomic.Bool
	failed := make(chan string, 1)
	go func() {
		defer done.Store(true)
		for i := 0; i < reissues; i++ {
			if res := run(t, create...); res.code != 0 {
				failed <- fmt.Sprintf("re-issue %d exited %d: %s", i, res.code, res.stderr)
				return
			}
		}
	}()

	var loads, torn, unloadable int
	var firstTorn, firstUnloadable string
	whole := func(path string) bool {
		b, err := atomicfile.Read(path)
		if err != nil {
			return false
		}
		block, rest := pem.Decode(b)
		return block != nil && len(rest) == 0
	}
	for !done.Load() {
		loads++
		for _, p := range []string{certPath, keyPath} {
			if !whole(p) {
				torn++
				if firstTorn == "" {
					firstTorn = p
				}
			}
		}
		if _, err := loadPair(certPath, keyPath); err != nil {
			unloadable++
			if firstUnloadable == "" {
				firstUnloadable = err.Error()
			}
		}
	}
	select {
	case msg := <-failed:
		t.Fatal(msg)
	default:
	}
	t.Logf("%d loads during %d re-issues", loads, reissues)
	if torn > 0 {
		t.Errorf("%d reads found a file that was not one whole PEM block, the first %s", torn, firstTorn)
	}
	if unloadable > 0 {
		t.Errorf("%d of %d loads failed, the first: %s", unloadable, loads, firstUnloadable)
	}
	if _, err := loadPair(certPath, keyPath); err != nil {
		t.Errorf("after the last re-issue: %v", err)
	}
	for p, f := range held {
		was, err := f.Stat()
		if err != nil {
			t.Fatal(err)
		}
		now, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if os.SameFile(was, now) {
			t.Errorf("%s is the same file after %d re-issues: it was written in place, not replaced", p, reissues)
		}
	}
}

// A pair that is wrong for good is still an error, after loadPair has
// waited pairSettle for it to become right: the retry absorbs a renewal in
// progress and must not hide a broken credential.
func TestLoadPairStillRefusesAPairThatNeverMatches(t *testing.T) {
	settle, retry := pairSettle, pairRetry
	pairSettle, pairRetry = 100*time.Millisecond, 10*time.Millisecond
	t.Cleanup(func() { pairSettle, pairRetry = settle, retry })

	dir := t.TempDir()
	files := pki.RoleFiles(dir, pki.RoleHub)
	ca, err := files.CreateCA(pki.ECDSAP384, "test CA", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	certKey, err := pki.GenerateKey(pki.ECDSAP384)
	if err != nil {
		t.Fatal(err)
	}
	der, err := ca.IssueOperator(certKey, "ed", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	otherKey, err := pki.GenerateKey(pki.ECDSAP384)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM, err := pki.EncodeKey(otherKey)
	if err != nil {
		t.Fatal(err)
	}
	certPath, keyPath := filepath.Join(dir, "op.crt"), filepath.Join(dir, "op.key")
	if err := os.WriteFile(certPath, pki.EncodeCert(der), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_, err = loadPair(certPath, keyPath)
	if err == nil || !strings.Contains(err.Error(), "do not go together") {
		t.Fatalf("loadPair = %v, want a refusal", err)
	}
	if took := time.Since(start); took < pairSettle {
		t.Errorf("refused after %v, before pairSettle (%v): it did not wait for a renewal", took, pairSettle)
	}

	// A file that is not there is said at once: no renewal removes one.
	start = time.Now()
	if _, err := loadPair(filepath.Join(dir, "absent.crt"), keyPath); err == nil {
		t.Fatal("loadPair of a missing certificate succeeded")
	}
	if took := time.Since(start); took >= pairSettle {
		t.Errorf("a missing file took %v to report", took)
	}
}

// Every file `keys operator create` and `keys operator renew` write arrives
// in one atomicfile.WriteAll, both pairs, key before certificate, so that
// the renames are back to back (DIVERGENCE 5.866.1). The reissue test above
// samples the race; this holds the writer's half of the fix deterministically.
func TestOperatorCommandsReplaceEveryFileInOneCall(t *testing.T) {
	root := t.TempDir()
	pkiDir := filepath.Join(root, "pki")
	files := pki.RoleFiles(pkiDir, pki.RoleHub)
	if _, err := files.CreateCA(pki.ECDSAP384, "test CA", 10*365*24*time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, _, err := files.EnsurePQCA("test CA (ML-DSA-87)", 10*365*24*time.Hour); err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(root, "hub.yaml")
	body := fmt.Sprintf("pki_dir: %s\nstate_dir: %s\ncache_dir: %s\n",
		pkiDir, filepath.Join(root, "state"), filepath.Join(root, "cache"))
	if err := os.WriteFile(config, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	var calls [][]string
	t.Cleanup(func(was func(...atomicfile.File) error) func() {
		return func() { replaceOperatorFiles = was }
	}(replaceOperatorFiles))
	replaceOperatorFiles = func(fs ...atomicfile.File) error {
		var names []string
		for _, f := range fs {
			names = append(names, filepath.Base(f.Path))
		}
		calls = append(calls, names)
		return atomicfile.WriteAll(fs...)
	}
	operator := func(argv ...string) {
		t.Helper()
		args, err := cli.Parse(append(argv, "--config", config))
		if err != nil {
			t.Fatal(err)
		}
		if code := runKeysOperator(args); code != 0 {
			t.Fatalf("%v exited %d", argv, code)
		}
	}
	pq := "operator-ed" + pki.PQSuffix

	operator("operator", "create", "ed")
	operator("operator", "create", "ed")
	if err := os.Remove(files.Path(pq + ".crt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(files.Path(pq + ".key")); err != nil {
		t.Fatal(err)
	}
	operator("operator", "renew", "ed")

	pair := []string{"operator-ed.key", "operator-ed.crt", pq + ".key", pq + ".crt"}
	want := [][]string{pair, pair, {"operator-ed.crt", pq + ".key", pq + ".crt"}}
	if !reflect.DeepEqual(calls, want) {
		t.Errorf("the operator's files were written in these calls:\n\t%v\nwant\n\t%v", calls, want)
	}
	if _, err := loadPair(files.Path("operator-ed.crt"), files.Path("operator-ed.key")); err != nil {
		t.Error(err)
	}
	if _, err := loadPair(files.Path(pq+".crt"), files.Path(pq+".key")); err != nil {
		t.Error(err)
	}
}
