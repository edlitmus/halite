//go:build unix

package pki

import "testing"

// A rename keeps the owner, so undoing the layout as root must not chown
// anything: the files go back owned by whoever owned them in hub/ and node/
// (DIVERGENCE 5.834 is about what OpenRole creates, and this creates nothing).
func TestUndoingTheLayoutAsRootChownsNothing(t *testing.T) {
	root := migratedSharedHost(t)
	handed := recordChowns(t)

	undo(t, root)

	if len(handed) != 0 {
		t.Errorf("undo chowned %v; a rename keeps the owner", handed)
	}
}
