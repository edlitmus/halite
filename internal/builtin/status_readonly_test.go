package builtin

import (
	"strings"
	"testing"
)

// The status beacon may call any function of the status module, from no
// job and past every grant, because every one of them only reads
// (findings 65 and 68 of the 2026-12-10 audit). A status function that
// changes the machine, or runs code it is given, would undo that.
func TestEveryStatusFunctionIsReadOnly(t *testing.T) {
	sigs := New().Exec.Signatures()
	count := 0
	for _, name := range sigs.Names() {
		if !strings.HasPrefix(name, "status.") {
			continue
		}
		count++
		sig, _ := sigs.Lookup(name)
		if sig.Mutates || sig.ArbitraryCode {
			t.Errorf("%s changes the machine or runs code, and the status beacon calls any status function", name)
		}
	}
	if count == 0 {
		t.Fatal("no status functions; this check has stopped checking")
	}
}
