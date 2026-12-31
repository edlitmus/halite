package builtin

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/halostat/halostat/internal/value"
)

// A seek_read larger than its bound is refused before anything is
// allocated. The buffer was the size asked for, so a size of many GiB
// stopped the root agent (finding 123 of the 2026-12-10 audit, DIVERGENCE
// 5.938). A read within the bound but past a file's end still answers
// with what is there.
func TestSeekReadRefusesASizeAboveItsBound(t *testing.T) {
	c := fileCtx(t, "")
	path := filepath.Join(t.TempDir(), "blob")
	writeFile(t, path, "0123456789")

	args := value.MapOf("path", path, "size", int64(1)<<40, "offset", int64(0))
	_, err := New().Exec.Call(c, "file.seek_read", args)
	if err == nil || !strings.Contains(err.Error(), "at most") {
		t.Fatalf("a 1 TiB read: %v, want a refusal naming the bound", err)
	}
	if got := patchCall(t, c, "file.seek_read", "path", path, "size", int64(seekReadMax), "offset", int64(2)); got != "23456789" {
		t.Errorf("a read of the bound past the end returned %q", got)
	}
}
