package pki

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestTheCommandRefusesWithStatusOneAndPointsAtTheRecoveryProcedure(t *testing.T) {
	root := migratedSharedHost(t)
	write(t, filepath.Join(root, CAKeyFile), "a CA the older hub made")
	var out, errOut strings.Builder

	status := UndoCommand(&out, &errOut, root, false)

	if status != 1 || out.Len() != 0 {
		t.Errorf("status %d, stdout %q", status, out.String())
	}
	for _, want := range []string{CAKeyFile, "Nothing was moved", "If the older hub already started"} {
		if !strings.Contains(errOut.String(), want) {
			t.Errorf("stderr lacks %q:\n%s", want, errOut.String())
		}
	}
}

func TestTheCommandOnAFlatDirectorySaysSoAndExitsZero(t *testing.T) {
	root := t.TempDir()
	lay(t, root, legacyHub)
	var out, errOut strings.Builder

	status := UndoCommand(&out, &errOut, root, false)

	if status != 0 || !strings.Contains(out.String(), "already in the flat layout") {
		t.Errorf("status %d: %s%s", status, out.String(), errOut.String())
	}
}
