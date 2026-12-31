package cli

import (
	"bytes"
	"strings"
	"testing"

	"github.com/halostat/halostat/internal/value"
)

// What a node returned reaches the terminal with its control characters
// spelled out, in values and in keys, in both formats that print them
// raw; a newline and a tab are kept. A compromised node's escapes moved
// the cursor over other nodes' rows, or set the clipboard (finding 106 of
// the 2026-12-10 audit, DIVERGENCE 5.962).
func TestControlCharactersFromANodeArePrintedNotSent(t *testing.T) {
	ret := value.MapOf(
		"web1\x1b[2K", value.MapOf("comment", "ok\r\x1b[1A\x1b]52;c;cm0gLXJmIH4=\x07", "lines", "a\n\tb"),
	)
	for _, f := range []Format{Nested, Txt} {
		var out bytes.Buffer
		if err := Write(&out, ret, f, 0); err != nil {
			t.Fatal(err)
		}
		got := out.String()
		for _, c := range []string{"\x1b", "\r", "\x07"} {
			if strings.Contains(got, c) {
				t.Errorf("format %v sent %q to the terminal:\n%s", f, c, got)
			}
		}
		if !strings.Contains(got, `\x1b`) {
			t.Errorf("format %v does not show the escape it removed:\n%s", f, got)
		}
	}
	var nested bytes.Buffer
	_ = Write(&nested, value.MapOf("lines", "a\n\tb"), Nested, 0)
	if !strings.Contains(nested.String(), "a\n        \tb") {
		t.Errorf("a newline and a tab were not kept:\n%q", nested.String())
	}
}
