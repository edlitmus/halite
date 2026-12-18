package hub

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A node's mine data grows only to maxMineFile. Update merges, so a node
// publishing a new function name each time grew its file without end
// (finding 111 of the 2026-12-10 audit, DIVERGENCE 5.943). The publication
// that would cross the bound is refused and what was there is kept.
func TestANodesMineStopsGrowingAtItsBound(t *testing.T) {
	dir := t.TempDir()
	store, err := OpenMineStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	chunk, _ := json.Marshal(strings.Repeat("x", 900<<10))
	var refused error
	for i := 0; i < 40 && refused == nil; i++ {
		refused = store.Update("web1.example", map[string]*MineEntry{
			fmt.Sprintf("fn%02d", i): {Data: chunk},
		})
	}
	if !errors.Is(refused, errMineTooLarge) {
		t.Fatalf("forty 900 KiB publications under new names were all kept: %v", refused)
	}
	info, err := os.Stat(filepath.Join(dir, "web1.example.json"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() > maxMineFile {
		t.Errorf("the stored mine is %d bytes, over the bound of %d", info.Size(), maxMineFile)
	}
	if _, err := store.Get("web1.example"); err != nil {
		t.Errorf("what was kept can no longer be read: %v", err)
	}
}
