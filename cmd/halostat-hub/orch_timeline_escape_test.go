package main

import (
	"io"
	"os"
	"strings"
	"testing"

	"github.com/halostat/halostat/internal/cli"
)

// A run's timeline shows a step's control characters as text. A step's
// comment is a node's words, and its escapes could rewrite the lines the
// operator had already read (finding 117 of the 2026-12-10 audit,
// DIVERGENCE 5.962).
func TestAnOrchestrationTimelineDoesNotSendANodesEscapes(t *testing.T) {
	raw := []byte(`{"jid":"20261217T000000000001","state":"failed","sls":["deploy"],"steps":[` +
		`{"id":"web\u001b[2K","fun":"salt.state","result":false,"comment":"ok\r\u001b[1A\u001b]0;pwned\u0007"}]}`)
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, stderr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = write, write
	renderOrch(raw, true, "", true, cli.Nested)
	os.Stdout, os.Stderr = stdout, stderr
	write.Close()
	got, _ := io.ReadAll(read)

	for _, c := range []string{"\x1b", "\r", "\x07"} {
		if strings.Contains(string(got), c) {
			t.Errorf("the timeline sent %q:\n%q", c, got)
		}
	}
	if !strings.Contains(string(got), `\x1b`) {
		t.Errorf("the timeline does not show the escape it removed:\n%s", got)
	}
}
