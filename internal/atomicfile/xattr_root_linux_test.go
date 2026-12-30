//go:build linux

package atomicfile

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// WritePreparedIn carries the replaced file's extended attributes as Write
// does: the file states write through it now (DIVERGENCE 5.857), so an
// SELinux label or an ACL that Write kept must not be lost by the move.
// A `user.` attribute stands in, as in TestWriteAtomicKeepsExtendedAttributes.
func TestWritePreparedInKeepsExtendedAttributes(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "sub", "conf")
	if err := os.WriteFile(path, []byte("old\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	plantAttributes(t, path)
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	prepared := false
	if err := WritePreparedIn(root, "sub/conf", []byte("new\n"), 0o644, func(*os.File) error {
		prepared = true
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !prepared {
		t.Error("prepare was not run")
	}
	got := make([]byte, 64)
	n, err := syscall.Getxattr(path, "user.halostat-planted", got)
	if err != nil || string(got[:n]) != "chosen" {
		t.Errorf("the rewritten file lost user.halostat-planted: %q, %v", got[:n], err)
	}
	if b, _ := os.ReadFile(path); string(b) != "new\n" {
		t.Errorf("contents %q", b)
	}
}

// The root-relative reader is held to keepExtendedAttributes' rule: a
// name that is a link, a FIFO or a directory gives nothing to keep. Inside
// a root a link is followed while it stays inside, O_NOFOLLOW or not, so
// this is the case the Lstat-then-SameFile in keepExtendedAttributesIn
// exists for.
func TestKeepExtendedAttributesInReadsOnlyTheReplacedFileItself(t *testing.T) {
	for _, swap := range []struct {
		name string
		make func(t *testing.T, source, at string)
	}{
		{"symbolic link", func(t *testing.T, source, at string) {
			if err := os.Symlink(source, at); err != nil {
				t.Fatal(err)
			}
		}},
		{"FIFO", func(t *testing.T, _, at string) {
			if err := syscall.Mkfifo(at, 0o644); err != nil {
				t.Fatal(err)
			}
		}},
		{"directory", func(t *testing.T, _, at string) {
			if err := os.Mkdir(at, 0o755); err != nil {
				t.Fatal(err)
			}
			plantAttributes(t, at)
		}},
	} {
		t.Run(swap.name, func(t *testing.T) {
			dir := t.TempDir()
			source := filepath.Join(dir, "elsewhere")
			if err := os.WriteFile(source, []byte("x\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			plantAttributes(t, source)
			swap.make(t, source, filepath.Join(dir, "conf"))
			root, err := os.OpenRoot(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			tmpPath := filepath.Join(dir, "tmp")
			tmp, err := os.OpenFile(tmpPath, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
			if err != nil {
				t.Fatal(err)
			}
			defer tmp.Close()
			done := make(chan error, 1)
			go func() { done <- keepExtendedAttributesIn(tmp, root, "conf", 0o600) }()
			select {
			case err := <-done:
				if err != nil {
					t.Fatalf("a swapped name is nothing to keep, not an error: %v", err)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("keepExtendedAttributesIn is still waiting on the swapped name")
			}
			untouched(t, tmpPath, 0o600)
		})
	}
}
