package builtin

import (
	"os"
	"runtime"
	"strings"
	"testing"

	"github.com/halostat/halostat/internal/value"
)

// `beacons.list available=True` says why a beacon cannot run here, from
// the beacon's own probe (issue 1270). Run unprivileged, the fanotify
// beacon cannot: on Linux for want of CAP_SYS_ADMIN, elsewhere because it
// is Linux only.
func TestTheAvailableListSaysWhyFanotifyCannotRunHere(t *testing.T) {
	if runtime.GOOS == "linux" && os.Geteuid() == 0 {
		t.Skip("as root the fanotify beacon can run; run unprivileged to see the reason")
	}
	got, err := listBeacons(nil, value.MapOf("available", true))
	if err != nil {
		t.Fatal(err)
	}
	entry, _ := got.(*value.Map).Get("fanotify")
	reason, _ := entry.(*value.Map).Get("unusable")
	want := "CAP_SYS_ADMIN"
	if runtime.GOOS != "linux" {
		want = "does not run on " + runtime.GOOS
	}
	if s, _ := reason.(string); !strings.Contains(s, want) {
		t.Fatalf("fanotify's entry says unusable=%v, want a reason naming %q", reason, want)
	}
}
