package redact

import (
	"strings"
	"testing"
)

// A password holding an unencoded "/", "?", "#" or "@" is redacted whole,
// and the host and path after it survive. The match ended at the first of
// those, so the password, or the part of it after the character, stayed in
// the text (finding 135 of the 2026-12-10 audit, DIVERGENCE 5.961).
func TestAURLPasswordWithReservedCharactersIsRedactedWhole(t *testing.T) {
	for _, password := range []string{"pa/ss-word9", "pa?ss-word9", "pa#ss-word9", "pa@ss-word9"} {
		line := "fetch https://deploy:" + password + "@files.example.com:8443/pkg.tgz failed"
		got := URLCredentials(line)
		want := "fetch https://" + URLPlaceholder + "@files.example.com:8443/pkg.tgz failed"
		if got != want {
			t.Errorf("password %q:\n got  %q\n want %q", password, got, want)
		}
		if strings.Contains(got, "word9") {
			t.Errorf("password %q survived in %q", password, got)
		}
	}
}

// The price, written down: a URL with an "@" in its path loses what is
// before the "@", because nothing in the text tells it from a password
// that holds a "/". A line's other URLs are untouched.
func TestAnAtInAURLPathShortensOnlyThatURL(t *testing.T) {
	got := URLCredentials("see https://h.example.com/u/a@b.example.org and https://c.example.com/y")
	want := "see https://" + URLPlaceholder + "@b.example.org and https://c.example.com/y"
	if got != want {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}
