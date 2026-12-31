package yaml

import (
	"encoding/base64"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/halostat/halostat/internal/value"
)

// EncodeOptions controls rendering.
type EncodeOptions struct {
	// Indent is the number of spaces per level. Default 2.
	Indent int
	// Flow renders collections inline, which is what the yaml_encode
	// template filter wants when it is embedding a value in one line.
	Flow bool
	// MaxBytes, when positive, stops block output soon after it passes
	// that many bytes, leaving it longer than MaxBytes so the caller can
	// tell and refuse it. Block style indents every line by its depth,
	// so its length is not bounded by the length of what it encodes: a
	// mapping nested ten thousand deep is ten kilobytes of keys and
	// a hundred megabytes of indentation. Flow style does not indent, so
	// it needs no stop. The template engine sets this.
	MaxBytes int64
}

// full reports whether block output has passed opts.MaxBytes.
func (o EncodeOptions) full(b *strings.Builder) bool {
	return o.MaxBytes > 0 && int64(b.Len()) > o.MaxBytes
}

// Encode renders a value as YAML. It is the inverse of Parse for every
// value Parse can produce, and it always quotes a string that would
// otherwise resolve to something else, so a round trip is stable.
func Encode(v any, opts EncodeOptions) string {
	if opts.Indent <= 0 {
		opts.Indent = 2
	}
	var b strings.Builder
	if opts.Flow {
		writeFlow(&b, v)
		return b.String()
	}
	writeBlock(&b, v, 0, opts)
	return b.String()
}

// EncodeScalar renders a single scalar, quoting it when a plain rendering
// would resolve to a different type, in the dumper's own style.
//
// It does *not* back yaml_dquote, yaml_squote or yaml_encode, whatever
// this comment used to say: each of those calls Quote or SingleQuote
// directly, because each answers a different question. yaml_encode in
// particular double-quotes a string always, as Salt's does.
func EncodeScalar(v any) string {
	var b strings.Builder
	writeScalar(&b, v)
	return b.String()
}

// writeBlock renders block-style YAML the way PyYAML's safe_dump does,
// because that is the YAML every existing Salt tree has seen.
//
// Two rules carry all of it, and the first is the one this build used to
// get wrong:
//
//   - A sequence sits at the same indentation as the key that owns it.
//     `beacons:` is followed by `- percent: 75%` in the same column, not
//     indented under it.
//   - The first element of a mapping or a sequence inside a sequence item
//     goes on the dash's own line, and the rest align under it: `- a: 1`
//     then `  b: 2`.
//
// Both are legal either way and parse identically, so this is about the
// bytes in a file rather than the meaning. SPEC 10.1 pins the *parser* to
// PyYAML's dialect; writing what PyYAML writes is the same argument
// applied to the other direction, and it is what keeps `file.serialize`
// from rewriting every file it manages on the first run after a
// migration.
func writeBlock(b *strings.Builder, v any, indent int, opts EncodeOptions) {
	if opts.full(b) {
		return
	}
	pad := strings.Repeat(" ", indent)
	switch t := v.(type) {
	case *value.Map:
		if t.Len() == 0 {
			b.WriteString("{}\n")
			return
		}
		for _, e := range t.Entries() {
			if opts.full(b) {
				return
			}
			b.WriteString(pad)
			writeKey(b, e.Key)
			b.WriteByte(':')
			writeChild(b, e.Val, indent, opts)
		}
	case []any:
		if len(t) == 0 {
			b.WriteString("[]\n")
			return
		}
		for _, item := range t {
			if opts.full(b) {
				return
			}
			b.WriteString(pad)
			b.WriteByte('-')
			writeSeqItem(b, item, indent, opts)
		}
	default:
		writeScalar(b, v)
		b.WriteByte('\n')
	}
}

// writeChild renders the value that follows a "key:".
//
// A nested mapping is indented; a nested sequence is *not*, which is the
// rule that makes this PyYAML's output rather than merely valid YAML.
func writeChild(b *strings.Builder, v any, indent int, opts EncodeOptions) {
	switch t := v.(type) {
	case *value.Map:
		if t.Len() == 0 {
			b.WriteString(" {}\n")
			return
		}
		b.WriteByte('\n')
		writeBlock(b, v, indent+opts.Indent, opts)
	case []any:
		if len(t) == 0 {
			b.WriteString(" []\n")
			return
		}
		b.WriteByte('\n')
		writeBlock(b, v, indent, opts)
	default:
		b.WriteByte(' ')
		writeScalar(b, v)
		b.WriteByte('\n')
	}
}

// writeSeqItem renders the value that follows a "-". The first element
// shares the dash's line and the rest are indented past it, so a mapping
// in a list reads `- a: 1` / `  b: 2`.
func writeSeqItem(b *strings.Builder, v any, indent int, opts EncodeOptions) {
	if opts.full(b) {
		return
	}
	inner := indent + opts.Indent
	pad := strings.Repeat(" ", inner)
	switch t := v.(type) {
	case *value.Map:
		if t.Len() == 0 {
			b.WriteString(" {}\n")
			return
		}
		for i, e := range t.Entries() {
			if opts.full(b) {
				return
			}
			if i == 0 {
				b.WriteByte(' ')
			} else {
				b.WriteString(pad)
			}
			writeKey(b, e.Key)
			b.WriteByte(':')
			writeChild(b, e.Val, inner, opts)
		}
	case []any:
		if len(t) == 0 {
			b.WriteString(" []\n")
			return
		}
		for i, item := range t {
			if opts.full(b) {
				return
			}
			if i == 0 {
				b.WriteByte(' ')
			} else {
				b.WriteString(pad)
			}
			b.WriteByte('-')
			writeSeqItem(b, item, inner, opts)
		}
	default:
		b.WriteByte(' ')
		writeScalar(b, v)
		b.WriteByte('\n')
	}
}

func writeFlow(b *strings.Builder, v any) {
	switch t := v.(type) {
	case *value.Map:
		b.WriteByte('{')
		for i, e := range t.Entries() {
			if i > 0 {
				b.WriteString(", ")
			}
			writeKey(b, e.Key)
			b.WriteString(": ")
			writeFlow(b, e.Val)
		}
		b.WriteByte('}')
	case []any:
		b.WriteByte('[')
		for i, item := range t {
			if i > 0 {
				b.WriteString(", ")
			}
			writeFlow(b, item)
		}
		b.WriteByte(']')
	default:
		writeScalar(b, v)
	}
}

// writeKey renders a mapping key, which is held to a stricter rule than a
// value.
//
// A value is quoted when a plain rendering would resolve to something
// else. A key has to survive one more thing: the lookahead that decides
// whether a line is a mapping entry at all, which tracks quoting and flow
// nesting as it hunts for the colon. `b[1]` is a perfectly good plain
// scalar as a value, and as a key its `[` opens a flow collection to that
// lookahead, so the entry stops being an entry.
//
// The rule is therefore an allowlist rather than a list of characters
// to avoid. Trying to name the dangerous ones lost twice: first to `[`, then
// to a key holding a colon and a quote. Salt keys are identifiers, paths,
// and the occasional sentence, all of which pass.
func writeKey(b *strings.Builder, v any) {
	if s, ok := v.(string); ok && !plainSafeKey(s) {
		b.WriteString(Quote(s))
		return
	}
	writeScalar(b, v)
}

// plainSafeKey reports whether a string can be written as a plain mapping
// key and read back as itself.
func plainSafeKey(s string) bool {
	if needsQuoting(s) || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '_', r == '-', r == '.', r == '/', r == '+', r == ' ':
		default:
			return false
		}
	}
	return true
}

func writeScalar(b *strings.Builder, v any) {
	switch t := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		b.WriteString(strconv.FormatBool(t))
	case int64:
		b.WriteString(strconv.FormatInt(t, 10))
	case int:
		b.WriteString(strconv.Itoa(t))
	case float64:
		switch {
		case math.IsInf(t, 1):
			b.WriteString(".inf")
		case math.IsInf(t, -1):
			b.WriteString("-.inf")
		case math.IsNaN(t):
			b.WriteString(".nan")
		default:
			s := strconv.FormatFloat(t, 'g', -1, 64)
			b.WriteString(s)
			// Keep a whole-number float from resolving back as an int.
			if !strings.ContainsAny(s, ".eEn") {
				b.WriteString(".0")
			}
		}
	case []byte:
		b.WriteString("!!binary ")
		b.WriteString(base64.StdEncoding.EncodeToString(t))
	case time.Time:
		b.WriteString("!!timestamp ")
		b.WriteString(t.Format(time.RFC3339Nano))
	case string:
		if !utf8.ValidString(t) {
			// A string can reach the encoder holding bytes that are not
			// UTF-8: cmd.run returns whatever a program wrote. YAML is
			// UTF-8, so the honest rendering is the binary tag, which
			// round-trips exactly instead of producing a document the
			// parser then refuses.
			b.WriteString("!!binary ")
			b.WriteString(base64.StdEncoding.EncodeToString([]byte(t)))
			return
		}
		writeString(b, t)
	default:
		writeString(b, fmt.Sprint(v))
	}
}

// writeString renders a string, quoting it whenever a plain rendering
// would parse back as something other than this string.
//
// Single quotes are preferred, because that is what PyYAML reaches for
// and therefore what every file a Salt tree has written looks like:
// `'yes'`, not `"yes"`. Double quotes are for the strings a single-quoted
// scalar cannot carry literally -- a tab, a newline, a control character
// -- which is the same line PyYAML draws.
func writeString(b *strings.Builder, s string) {
	if !needsQuoting(s) {
		b.WriteString(s)
		return
	}
	if needsEscaping(s) {
		b.WriteString(Quote(s))
		return
	}
	b.WriteString(SingleQuote(s))
}

// needsEscaping reports whether a string holds something that only a
// double-quoted scalar can render. A single-quoted scalar carries every
// printable character literally -- doubling an apostrophe is its one
// escape -- so this is the control characters and the whitespace that
// would otherwise fold.
func needsEscaping(s string) bool {
	for _, r := range s {
		if r == '\n' || r == '\r' || r == '\t' || r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

// Quote renders a string as a double-quoted YAML scalar with the escapes
// the parser accepts. It backs the yaml_dquote filter.
func Quote(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\n':
			b.WriteString(`\n`)
		case '\t':
			b.WriteString(`\t`)
		case '\r':
			b.WriteString(`\r`)
		default:
			if r < 0x20 {
				fmt.Fprintf(&b, `\x%02x`, r)
				continue
			}
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

// SingleQuote renders a string as a single-quoted YAML scalar, as PyYAML's
// Emitter.write_single_quoted does at unbounded width, which is Salt's
// yaml_squote (salt/utils/yamlencoding.py). It backs that filter.
//
// It used to double the apostrophe and stop. But a single-quoted scalar
// folds its line breaks -- one newline reads back as a space -- so "a\nb"
// read back as "a b", and a PEM key or any multi-line secret through
// yaml_squote came out mangled with no error (issue 321, section 5).
// PyYAML writes a run of line breaks (\n, \x85, \u2028, \u2029) that
// starts with \n with one more \n in front of it, which is exactly what
// folding takes away; a carriage return is not a break to it and is
// written as it stands. Held to PyYAML 6.0.1 by 2,011 cases
// (testdata/squote.jsonl).
//
// The dumper never comes here with a line break -- needsEscaping sends
// those to Quote -- so this matters to the filter alone.
func SingleQuote(s string) string {
	isBreak := func(r rune) bool { return r == '\n' || r == '\u0085' || r == '\u2028' || r == '\u2029' }
	var b strings.Builder
	b.WriteByte('\'')
	rs := []rune(s)
	for i := 0; i < len(rs); {
		r := rs[i]
		switch {
		case isBreak(r):
			j := i
			for j < len(rs) && isBreak(rs[j]) {
				j++
			}
			if r == '\n' {
				b.WriteByte('\n')
			}
			b.WriteString(string(rs[i:j]))
			i = j
			continue
		case r == '\'':
			b.WriteString("''")
		default:
			b.WriteRune(r)
		}
		i++
	}
	b.WriteByte('\'')
	return b.String()
}

func needsQuoting(s string) bool {
	if s == "" {
		return true
	}
	// A string that would resolve to a non-string must be quoted, and so
	// must one that only stays a string by way of a lint warning: output
	// this encoder produced should never make `lint` complain. The probe
	// runs through the real resolver so that the encoder and the parser
	// can never disagree about what is ambiguous.
	probe := &parser{opts: Options{Bool11: true}}
	if v := probe.resolvePlain(s, value.Pos{}); v != any(s) || len(probe.warnings) > 0 {
		return true
	}
	switch s[0] {
	case '-', '?', ':', ',', '[', ']', '{', '}', '#', '&', '*', '!', '|', '>', '\'', '"', '%', '@', '`', ' ':
		return true
	}
	if strings.ContainsAny(s, "\n\r\t\x00") {
		return true
	}
	if strings.Contains(s, ": ") || strings.HasSuffix(s, ":") || strings.Contains(s, " #") {
		return true
	}
	if s != strings.TrimSpace(s) {
		return true
	}
	return false
}
