package sshexec

import "strings"

// The frames the pushed binary writes around its return. They match
// `halostat-node oneshot`'s, and the constants are repeated here rather
// than imported because this package must not depend on a command.
const (
	begin = "--- halostat-oneshot-begin ---"
	end   = "--- halostat-oneshot-end ---"
)

// Unframe pulls the return out of a target's stdout.
//
// SPEC 21.1 asks for a framed delimiter and the reason is what else
// arrives on that stream: a login banner, a motd, a sudo lecture, a
// shell profile that echoes something, and — on a machine somebody has
// been fiddling with — a `.bashrc` that prints a joke. Without the
// frame the caller parses "welcome to production" as JSON and reports
// that the target answered nonsense.
//
// The *last* frame is taken, not the first: a banner that happens to
// contain the begin marker is a banner, and the return is what the
// binary wrote last.
//
// And a frame is three whole lines -- begin, the return, end -- because
// that is what the binary writes, and the return is compact JSON, which
// cannot hold a raw newline. A marker inside a string of the return is
// therefore never a line of its own. Finding the markers anywhere in the
// text, as this did, let anybody whose words reached the return -- a
// file's contents, a command's output -- write both markers and a forged
// return between them, which was the last frame and so was believed
// (finding 136 of the 2026-12-10 audit, DIVERGENCE 5.964).
func Unframe(stdout string) (string, bool) {
	lines := strings.Split(stdout, "\n")
	for i := len(lines) - 1; i >= 2; i-- {
		if strings.TrimSpace(lines[i]) != end || strings.TrimSpace(lines[i-2]) != begin {
			continue
		}
		return strings.TrimSpace(lines[i-1]), true
	}
	// No complete frame: no output from the binary, or a run that was
	// cut off part-way -- killed, or the connection dropped. Reporting
	// partial text as a return would be reporting a truncated JSON object
	// as an answer.
	return "", false
}
