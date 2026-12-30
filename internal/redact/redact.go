// Package redact scrubs known secret values out of text.
//
// SPEC section 26.1: "A value-based redactor is seeded with every
// decrypted pillar value, every token, and every configured secret, and
// scrubs them from every log record, event, and error message.
// Redaction is applied at the sink, so a value cannot escape through a
// path that forgot to redact."
//
// The sink is the point. A redactor that each caller has to remember to
// invoke is a redactor that leaks the first time somebody adds a log
// line, and the whole reason a decrypted pillar value is dangerous is
// that it travels through code that has no idea what it is holding.
//
// The line this draws is between a diagnostic and requested data. A log
// record, a warning, and an error message are scrubbed. `pillar items`
// is not: it was asked for the pillar, and answering with asterisks
// would be a different program.
package redact

import (
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/halostat/halostat/internal/value"
)

// Placeholder replaces a secret. It is the same string Salt uses, so an
// operator who has seen one recognises the other.
const Placeholder = "**********"

// minLength is the shortest value worth scrubbing.
//
// A one- or two-character secret cannot be removed from text without
// removing everything that happens to look like it: a pillar value of
// "1" would turn every number in every message into asterisks, which
// destroys the diagnostics without protecting anything, because a
// one-character secret was never secret. Salt draws a similar line.
const minLength = 6

// URLPlaceholder replaces the credentials inside a URL. It is the token
// Salt writes, so an operator who has read one comment recognises the
// other.
const URLPlaceholder = "<redacted>"

// urlCredentials matches the userinfo of a URL: a scheme, "://", and
// everything up to the "@" that ends it.
//
// The character class is what keeps this honest. Salt's own regex is
// `(https?)://.*@`, which is greedy and unanchored, so a line holding a
// URL and a later "@" — a second source, an address in the same
// sentence — is eaten from the first "://" to the last "@", taking the
// diagnostic with it. Excluding "/", "?", "#", whitespace and a second
// "@" bounds the match to the authority component, where userinfo is
// the only thing that can live. See DIVERGENCE 5.103.
//
// That class also ended the match at a "/", "?", "#" or "@" inside a
// password that was not percent-encoded, so `https://u:p/ss@host` matched
// nothing and the password stayed in the diagnostic (finding 135 of
// the 2026-12-10 audit, DIVERGENCE 5.961). Bounded by whitespace instead:
// the userinfo runs, within one unbroken token, to the last "@" followed
// by something shaped like a host and then the end of the authority. The
// price is that a URL with an "@" in its path or query loses the part
// before it, which is a diagnostic made shorter rather than a credential
// printed; two URLs separated by a space, the 5.103 case, are still two.
var urlCredentials = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.\-]*)://\S*@([A-Za-z0-9.\-\[\]:]*[A-Za-z0-9\]])([/?#\s]|$)`)

// URLCredentials removes the user and password from every URL in text.
//
// This is the half of redaction that no set of known values can cover:
// a credential embedded in a `source:` URL was never a pillar value, so
// nothing ever handed it to Add, and it travels in the one place a
// failing state is certain to print — its own comment, which goes on
// into the job return, the job cache, and the logs.
//
// Every scheme is covered, not just http and https as Salt does: a
// credential in a `git+ssh://` or an `ftp://` URL is the same
// credential, and the cost of the wider match is a "<redacted>" in
// front of an "@" that was never secret.
func URLCredentials(text string) string {
	// The common case is text with no URL in it at all.
	if !strings.Contains(text, "@") {
		return text
	}
	return urlCredentials.ReplaceAllString(text, "${1}://"+URLPlaceholder+"@${2}${3}")
}

// Set is a collection of secret values, safe for concurrent use: values
// are added while a tree renders and read while it logs.
type Set struct {
	mu     sync.RWMutex
	values []string
	// short holds the secrets too short to scrub from text, for Holds
	// alone. A five-character password cannot be replaced wherever it
	// appears in a message without replacing every word that resembles
	// it, but `halostat-node pillar items` printing it in full when it is
	// a whole pillar value is a different thing, and it is still a
	// secret there.
	short map[string]bool
}

// New returns an empty set.
func New() *Set { return &Set{} }

// Add records a secret. Values shorter than minLength are ignored, and
// so is one already held.
func (s *Set) Add(v string) {
	v = strings.TrimSpace(v)
	if v == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(v) < minLength {
		if s.short == nil {
			s.short = map[string]bool{}
		}
		s.short[v] = true
		return
	}
	for _, existing := range s.values {
		if existing == v {
			return
		}
	}
	s.values = append(s.values, v)
	// Longest first, so a secret that contains another is replaced
	// whole rather than leaving the tail of it in the text.
	sort.Slice(s.values, func(i, j int) bool { return len(s.values[i]) > len(s.values[j]) })
}

// AddTree walks a parsed value and records every string in it. This is
// what a decrypted pillar file is handed to: which of its values are
// secret is not knowable from here, and everything that arrived
// encrypted was encrypted for a reason.
//
// *value.Map is listed explicitly, and the import it costs is the point.
// A pillar arrives as a *value.Map and nothing else: it is what the hub
// sends and what `DecodeJSON` returns. For as long as this switch knew
// only `map[string]any`, the node handed its whole pillar over and the
// set recorded nothing at all, silently — every decrypted value stayed
// printable, and the redactor reported itself empty rather than wrong.
// Naming the type means a change to it is a compile error here instead
// of a quiet return to that. See DIVERGENCE 5.103.
func (s *Set) AddTree(v any) {
	switch t := v.(type) {
	case string:
		s.Add(t)
	case []any:
		for _, item := range t {
			s.AddTree(item)
		}
	case map[string]any:
		for _, item := range t {
			s.AddTree(item)
		}
	case *value.Map:
		for _, e := range t.Entries() {
			s.AddTree(e.Val)
		}
	}
}

// Len reports how many values are held, for a diagnostic about the
// redactor itself.
func (s *Set) Len() int {
	if s == nil {
		return 0
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.values)
}

// Scrub replaces every known secret in a string, and the credentials
// inside any URL it holds.
//
// The URL pass runs whatever the set holds, including on a nil set. A
// hub with no encrypted pillar registers no values at all, and that hub
// is not the one that may print an operator's credentialed source URL —
// it is exactly the one that will.
func (s *Set) Scrub(text string) string {
	if text == "" {
		return text
	}
	text = URLCredentials(text)
	if s == nil {
		return text
	}
	return s.replaceOutside(text, nil, nil)
}

// ScrubLines is Scrub for text that is about to be split into lines and
// numbered, and it keeps the line count. A secret that spans lines is
// replaced line by line, a placeholder for each, so that line N of the
// result is line N of the text and a window cut from it still shows the
// line a parser named.
//
// The second result holds each line of every multi-line secret it
// replaced, as secrets of their own, for scrubbing a message derived
// from the same text -- a parser's "after the mapping key %q", which
// quotes one line of the secret and none of the rest.
//
// This exists because Scrub at the sink cannot see a multi-line secret
// once the text has been split: render.Error numbers the rendered lines
// around a YAML failure, puts a template position in front of each, and
// the secret is then in the message line by line with no line holding
// the whole of it. Registering each line as a secret of its own would
// also work and was not done: a PEM's `-----BEGIN PRIVATE KEY-----`
// would then be scrubbed from every message on the machine, not only
// where it is part of a secret. The set returned here lives as long as
// one error. DIVERGENCE 5.407 asked for this, and 5.574 is the change.
func (s *Set) ScrubLines(text string) (string, *Set) {
	lines := New()
	if text == "" {
		return text, lines
	}
	// URLCredentials cannot change the line count: its match stops at
	// whitespace.
	text = URLCredentials(text)
	if s == nil {
		return text, lines
	}
	return s.replaceOutside(text, nil, lines), lines
}

// Holds reports whether v, whole, is a recorded secret -- including one
// too short for Scrub to remove from text.
func (s *Set) Holds(v string) bool {
	if s == nil {
		return false
	}
	v = strings.TrimSpace(v)
	if v == "" {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.short[v] {
		return true
	}
	for _, existing := range s.values {
		if existing == v {
			return true
		}
	}
	return false
}

// ScrubValue scrubs the strings inside a parsed value, leaving its shape
// alone.
func (s *Set) ScrubValue(v any) any {
	switch t := v.(type) {
	case string:
		return s.Scrub(t)
	case []any:
		out := make([]any, len(t))
		for i, item := range t {
			out[i] = s.ScrubValue(item)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, item := range t {
			out[k] = s.ScrubValue(item)
		}
		return out
	case *value.Map:
		// The ordered map of the nine-type model, which is what almost
		// everything structured in this project actually is: a state's
		// changes, a pillar fragment, a grain set, a doctor report
		// rendered for `--out json`.
		//
		// It was missing, so every one of those passed through this
		// function unchanged -- the redactor silently doing nothing to
		// the project's own central type, while the caller had done the
		// right thing by calling it. A scrub that cannot see the shape
		// it is handed is worse than no scrub, because the call site
		// reads as protection. DIVERGENCE 5.139.
		//
		// The keys are scrubbed as well as the values. A key can carry a
		// secret -- a pillar mapping keyed by a token, a grain whose name
		// came from a decrypted value -- and leaving them would be the
		// same fault one level down. Positions are carried over, because
		// they are what a diagnostic quotes.
		out := value.NewMap(t.Len())
		for _, e := range t.Entries() {
			out.SetAt(s.ScrubValue(e.Key), s.ScrubValue(e.Val), e.KeyPos, e.ValPos)
		}
		return out
	}
	return v
}

// MaskValue replaces the registered values inside a parsed value, and
// reports whether it replaced any. It is for data a caller asked for --
// a job's return -- where ScrubValue is for diagnostics, and it differs
// from ScrubValue in two ways, both deliberate.
//
// A string that is, whole, a registered secret is replaced even when it
// is too short for Scrub to find inside text (Holds). That is what the
// node's `pillar items` does with a five-character password, and a
// `pillar.get` of the same password is the same disclosure.
//
// URLCredentials is not run. This masks what the set holds and nothing
// else. The credential scanner rewrites every `scheme://user@` it sees,
// which in a diagnostic costs nothing and in a command's output turns
// `ssh://git@host/repo` into `ssh://<redacted>@host/repo` for a user
// name that was never secret. A credential in a URL that *is* a
// registered value is still masked, by the set.
//
// The second result lets a caller keep the bytes it was given when
// nothing matched, rather than re-encoding a value that did not change:
// a return that arrived already masked is then stored exactly as it came.
func (s *Set) MaskValue(v any) (any, bool) {
	if s == nil {
		return v, false
	}
	switch t := v.(type) {
	case string:
		if s.Holds(t) {
			return Placeholder, true
		}
		out := s.replaceOutside(t, nil, nil)
		return out, out != t
	case []any:
		changed := false
		out := make([]any, len(t))
		for i, item := range t {
			var c bool
			out[i], c = s.MaskValue(item)
			changed = changed || c
		}
		return out, changed
	case map[string]any:
		changed := false
		out := make(map[string]any, len(t))
		for k, item := range t {
			mk, ck := s.MaskValue(k)
			mv, cv := s.MaskValue(item)
			key, _ := mk.(string)
			out[key] = mv
			changed = changed || ck || cv
		}
		return out, changed
	case *value.Map:
		// Keys as well as values, for ScrubValue's reason: a mapping
		// keyed by a token carries the token in its key.
		changed := false
		out := value.NewMap(t.Len())
		for _, e := range t.Entries() {
			mk, ck := s.MaskValue(e.Key)
			mv, cv := s.MaskValue(e.Val)
			out.SetAt(mk, mv, e.KeyPos, e.ValPos)
			changed = changed || ck || cv
		}
		return out, changed
	}
	return v, false
}

// Keep marks text that must survive scrubbing.
//
// The schema of a state return is not data. `file.recurse`, a state's
// ID and the SLS it came from are how an operator finds the
// declaration; they are written in the tree, not derived from pillar.
// Once the redactor was actually seeded (see DIVERGENCE 5.103) it began
// replacing them, because a node's pillar holds ordinary words and
// `minLength` is six: a pillar value of "recurse" turns `file.recurse`
// into `file.**********`, and a whole run of diagnostics stops naming
// which states they are about.
//
// The exemption is from the *value set* only. URLCredentials still runs
// over a kept span, because an identifier is not a promise: the
// estate's own `archive.extracted` is declared with a credentialed URL
// as its state ID, so an exemption that turned redaction off entirely
// would put that credential back in every job return. A kept span is
// spared the pillar values, not the credential scanner.
type span struct{ start, end int }

// protectedSpans finds every occurrence of every kept literal.
func protectedSpans(text string, keep []string) []span {
	var out []span
	for _, k := range keep {
		if k == "" {
			continue
		}
		for from := 0; ; {
			i := strings.Index(text[from:], k)
			if i < 0 {
				break
			}
			at := from + i
			out = append(out, span{at, at + len(k)})
			from = at + len(k)
		}
	}
	if len(out) < 2 {
		return out
	}
	sort.Slice(out, func(i, j int) bool { return out[i].start < out[j].start })
	merged := make([]span, 0, len(out))
	merged = append(merged, out[0])
	for _, s := range out[1:] {
		last := &merged[len(merged)-1]
		if s.start <= last.end {
			if s.end > last.end {
				last.end = s.end
			}
			continue
		}
		merged = append(merged, s)
	}
	return merged
}

// containedBy reports whether [start,end) lies wholly inside one span.
func containedBy(spans []span, start, end int) bool {
	for _, sp := range spans {
		if start >= sp.start && end <= sp.end {
			return true
		}
	}
	return false
}

// ScrubExcept scrubs text, sparing a secret only where it sits wholly
// inside one of the kept identifiers.
//
// Containment rather than overlap, and matching against the whole text
// rather than the pieces between kept spans, are both load-bearing. The
// first version split the text at every kept span and scrubbed the
// pieces, which meant a short identifier destroyed redaction entirely:
// an SLS named `s` protected every "s" in the output, the pieces
// between them were fragments, and a decrypted pillar value split
// across two of them matched nothing and was printed in full. The node
// test that encrypts a token and looks for it in the run output caught
// that, which is what it is for.
//
// So a secret that merely touches an identifier still wins. Only one
// that the identifier entirely contains is spared, which is the case
// this exists for -- "recurse" inside `file.recurse`.
func (s *Set) ScrubExcept(text string, keep []string) string {
	if text == "" {
		return text
	}
	spans := protectedSpans(text, keep)
	if len(spans) == 0 {
		return s.Scrub(text)
	}
	return URLCredentials(s.replaceOutside(text, spans, nil))
}

// replaceOutside applies the value set to every occurrence that is not
// wholly inside a protected span. Scrub calls it with no spans.
//
// Every occurrence of every secret is found in the original text first,
// and only then is anything replaced: each run of bytes that one or more
// overlapping occurrences cover becomes one placeholder. Replacing as it
// went was the defect (DIVERGENCE 5.407). Scrub ran strings.ReplaceAll
// per secret, so with secrets "alpha-shared" and "shared-omega" the
// first replacement consumed "shared" and the second no longer matched,
// leaving "-omega" — a tail of a secret — in the text. This function
// marked replaced bytes and skipped an occurrence that started on one,
// which lost the same tail. A secret overlapping itself ("abcabc" in
// "abcabcabc") lost its last bytes the same way, because the search
// resumed after each match rather than one byte on.
//
// A secret that contains another is covered whole by the longer one's
// occurrence, which is what "longest first" used to buy. Two secrets
// that merely touch are two placeholders, as they were.
//
// With lines non-nil a run that spans lines becomes a placeholder per
// line, newlines kept, and each of its lines is added to lines
// (ScrubLines).
func (s *Set) replaceOutside(text string, spans []span, lines *Set) string {
	if s == nil {
		return text
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	var hits []span
	for _, v := range s.values {
		for from := 0; from <= len(text)-len(v); {
			i := strings.Index(text[from:], v)
			if i < 0 {
				break
			}
			at := from + i
			from = at + 1
			if containedBy(spans, at, at+len(v)) {
				continue
			}
			hits = append(hits, span{at, at + len(v)})
		}
	}
	if len(hits) == 0 {
		return text
	}
	sort.Slice(hits, func(i, j int) bool { return hits[i].start < hits[j].start })
	var b strings.Builder
	at := 0
	for i := 0; i < len(hits); {
		run := hits[i]
		for i++; i < len(hits) && hits[i].start < run.end; i++ {
			if hits[i].end > run.end {
				run.end = hits[i].end
			}
		}
		b.WriteString(text[at:run.start])
		if covered := text[run.start:run.end]; lines != nil && strings.Contains(covered, "\n") {
			for j, line := range strings.Split(covered, "\n") {
				if j > 0 {
					b.WriteByte('\n')
				}
				b.WriteString(Placeholder)
				lines.Add(line)
			}
		} else {
			b.WriteString(Placeholder)
		}
		at = run.end
	}
	b.WriteString(text[at:])
	return b.String()
}
