package main

import (
	"strings"
	"testing"

	"github.com/halostat/halostat/internal/pki"
)

// The build policy reads usage text from raw literals in this package, so the
// node cannot embed pki.UndoUsage; this holds the copy equal to the one the
// hub prints.
func TestTheNodesUndoHelpIsTheHubsUndoHelp(t *testing.T) {
	if !strings.Contains(usage, pki.UndoUsage) {
		t.Errorf("the usage text lacks pki.UndoUsage:\n%s", pki.UndoUsage)
	}
}
