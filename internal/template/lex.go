// Package template is halostat's Jinja2-compatible template engine.
//
// Existing SLS trees are full of Jinja, and requiring a rewrite to Go's
// text/template would defeat the point of the project, so the engine is
// written rather than imported. It is a subset, defined by SPEC section
// 10.2, and the subset is large enough that a well-formed Salt tree
// renders unchanged.
//
// Two deliberate departures from Jinja are worth knowing before reading
// further. Undefined names are strict by default (section 10.2.6), so a
// missing pillar value is an error naming the file, line, and identifier
// rather than an empty string that produces a state which silently does
// the wrong thing. And the random filters are seeded deterministically per
// render (section 10.2.4), so a test=True run and the real run that
// follows it agree.
package template

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Pos is a position in a template source.
type Pos struct {
	File string
	Line int
	Col  int
}

func (p Pos) String() string {
	if p.File == "" {
		return fmt.Sprintf("line %d, column %d", p.Line, p.Col)
	}
	return fmt.Sprintf("%s:%d:%d", p.File, p.Line, p.Col)
}

type tokenKind int

const (
	tokEOF tokenKind = iota
	tokText
	tokVarStart // {{
	tokVarEnd   // }}
	tokTagStart // {%
	tokTagEnd   // %}
	tokName     // identifier or keyword
	tokString   // quoted literal
	tokInt      //
	tokFloat    //
	tokOp       // operator or punctuation
)

type token struct {
	kind tokenKind
	val  string
	num  any // int64 or float64 for tokInt/tokFloat
	pos  Pos
}

func (t token) String() string {
	switch t.kind {
	case tokEOF:
		return "end of template"
	case tokText:
		return "text"
	case tokVarStart:
		return "{{"
	case tokVarEnd:
		return "}}"
	case tokTagStart:
		return "{%"
	case tokTagEnd:
		return "%}"
	case tokString:
		return fmt.Sprintf("string %q", t.val)
	default:
		return fmt.Sprintf("%q", t.val)
	}
}

// Delimiters configure the markers the lexer recognises. Some SLS files
// template a file that itself contains {{ and need to move them.
type Delimiters struct {
	VarStart, VarEnd         string
	BlockStart, BlockEnd     string
	CommentStart, CommentEnd string
}

// DefaultDelimiters are Jinja's.
func DefaultDelimiters() Delimiters {
	return Delimiters{
		VarStart: "{{", VarEnd: "}}",
		BlockStart: "{%", BlockEnd: "%}",
		CommentStart: "{#", CommentEnd: "#}",
	}
}

type lexer struct {
	src    string
	file   string
	off    int
	line   int
	col    int
	delims Delimiters
	opts   lexOptions
	toks   []token
	// trimNextText records that the tag just closed asked, with `-%}` or
	// `-}}`, for the whitespace after it to go.
	trimNextText bool
	// atLineStart says the next literal span begins at the start of a
	// line, which is what lstrip_blocks acts on. It is not always
	// visible in the span itself: trim_blocks removes the newline that
	// put it there.
	atLineStart bool
	// keepNextText records that the tag just closed asked, with `+%}`, for
	// the text after it to be left alone. It is the explicit opposite of
	// `-%}` and turns off `trim_blocks` for that one delimiter.
	keepNextText bool
	// bracketDepth counts unmatched `(`, `[`, and `{` inside the tag being
	// lexed. `}}` starts with the same byte that closes a dict or set
	// literal, so `{"foo": 1}}}` has three `}` in a row belonging to two
	// different things; the close delimiter is only tried while nothing
	// is still open, exactly as Jinja's own lexer does it.
	bracketDepth int
	// nextDelim caches, per opening delimiter (variable, block, comment),
	// the offset of its next occurrence at or after the offset it was
	// searched from, or len(src) when there is none. Searching the rest
	// of the source for all three on every tag made lexing quadratic in
	// any template that lacks one of them, which is most: 4,000 `{% if
	// %}` with no `{{` in them took 160 ms to lex, 20,000 lines of them
	// 4.6 s, and 100,000 nested ones 110 s. With the cache every delimiter's searches cover
	// disjoint stretches of the source, so the whole is linear.
	nextDelim [3]int
	// delimValid says nextDelim[i] has been filled.
	delimValid [3]bool
	// scanned counts the bytes findNextDelim has handed to strings.Index:
	// up to the end of the match, or to the end of the source when there
	// is none. It is the lexer's whole cost of looking for delimiters, and
	// it is kept so TestLexingIsLinear can measure that cost exactly rather
	// than infer it from a clock, which a loaded CI runner made lie. It is
	// read by nothing else.
	scanned int
}

type lexOptions struct {
	TrimBlocks   bool
	LstripBlocks bool
}

func lex(src, file string, delims Delimiters, opts lexOptions) ([]token, error) {
	l := newLexer(src, file, delims, opts)
	if err := l.run(); err != nil {
		return nil, err
	}
	return l.toks, nil
}

// newLexer is separate from lex so that a test can run the same lexer
// lex runs and then read what it counted.
func newLexer(src, file string, delims Delimiters, opts lexOptions) *lexer {
	return &lexer{src: src, file: file, line: 1, col: 1, delims: delims, opts: opts, atLineStart: true}
}

func (l *lexer) pos() Pos { return Pos{File: l.file, Line: l.line, Col: l.col} }

func (l *lexer) advance(n int) {
	for i := 0; i < n && l.off < len(l.src); i++ {
		if l.src[l.off] == '\n' {
			l.line++
			l.col = 1
		} else {
			l.col++
		}
		l.off++
	}
}

func (l *lexer) emit(t token) { l.toks = append(l.toks, t) }

func (l *lexer) run() error {
	for l.off < len(l.src) {
		next, kind := l.findNextDelim()
		if next < 0 {
			l.emitText(l.src[l.off:], false, false, followedByNothing)
			l.advance(len(l.src) - l.off)
			break
		}

		raw := l.src[l.off:next]
		// A `-` immediately after the opening delimiter strips the
		// whitespace before the tag.
		openLen := l.delimLen(kind)
		var marker byte
		if next+openLen < len(l.src) {
			marker = l.src[next+openLen]
		}
		l.emitText(raw, marker == '-', marker == '+', kindFollowing(kind))
		l.advance(next - l.off)

		switch kind {
		case tokVarStart:
			if err := l.lexTag(l.delims.VarStart, l.delims.VarEnd, tokVarStart, tokVarEnd); err != nil {
				return err
			}
		case tokTagStart:
			if err := l.lexBlock(); err != nil {
				return err
			}
		default: // comment
			if err := l.lexComment(); err != nil {
				return err
			}
		}
	}
	l.emit(token{kind: tokEOF, pos: l.pos()})
	return nil
}

func (l *lexer) delimLen(kind tokenKind) int {
	switch kind {
	case tokVarStart:
		return len(l.delims.VarStart)
	case tokTagStart:
		return len(l.delims.BlockStart)
	default:
		return len(l.delims.CommentStart)
	}
}

// findNextDelim reports the offset of the next opening delimiter and which
// one it is.
func (l *lexer) findNextDelim() (int, tokenKind) {
	best := -1
	var kind tokenKind
	for n, c := range [3]struct {
		s string
		k tokenKind
	}{
		{l.delims.VarStart, tokVarStart},
		{l.delims.BlockStart, tokTagStart},
		{l.delims.CommentStart, 0},
	} {
		// A cached occurrence behind the cursor was consumed inside a
		// tag (a `{{` in a string literal, say), so search again from
		// here. One at or ahead of it is still the next, because the
		// source between the cursor and it has already been searched.
		if !l.delimValid[n] || l.nextDelim[n] < l.off {
			l.nextDelim[n] = len(l.src)
			if i := strings.Index(l.src[l.off:], c.s); i >= 0 {
				l.nextDelim[n] = l.off + i
				l.scanned += i + len(c.s)
			} else {
				l.scanned += len(l.src) - l.off
			}
			l.delimValid[n] = true
		}
		if at := l.nextDelim[n]; at < len(l.src) && (best < 0 || at < best) {
			best, kind = at, c.k
		}
	}
	return best, kind
}

// kindFollowing maps the delimiter findNextDelim found onto what it
// means for the whitespace before it. A comment has no token kind of its
// own, so findNextDelim reports it as zero.
func kindFollowing(kind tokenKind) followedBy {
	switch kind {
	case tokVarStart:
		return followedByVariable
	case tokTagStart:
		return followedByBlock
	}
	return followedByComment
}

// followedBy says what ends a literal span, because `lstrip_blocks`
// depends on it: Jinja strips the whitespace running from a line start
// to a *block* tag or a comment, and leaves it before a variable or at
// the end of the template.
type followedBy int

const (
	followedByNothing followedBy = iota
	followedByVariable
	followedByBlock
	followedByComment
)

// stripsLeadingWhitespace reports whether `lstrip_blocks` acts on the
// whitespace before this kind of tag.
func (f followedBy) stripsLeadingWhitespace() bool {
	return f == followedByBlock || f == followedByComment
}

// emitText writes a literal span, applying the whitespace controls.
//
// The reported position is where the text begins *after* trimming, not
// where the raw span began: the source map maps verbatim text line by
// line, so a position that is one line early puts every later diagnostic
// in the wrong place.
func (l *lexer) emitText(s string, trimAfter, keepBefore bool, next followedBy) {
	raw := s
	keepAfter := l.keepNextText
	l.keepNextText = false
	// trim_blocks eats the newline that ends a tag's line, which puts
	// what follows at the start of a line even though no newline remains
	// in the span for lstrip_blocks to find.
	openedLine := false
	switch {
	case l.trimNextText:
		s = strings.TrimLeft(s, " \t\r\n")
		l.trimNextText = false
	case keepAfter:
		// `+%}` asked for this text verbatim, so trim_blocks stands down.
	case l.opts.TrimBlocks && strings.HasPrefix(s, "\r\n"):
		s, openedLine = s[2:], true
	case l.opts.TrimBlocks && strings.HasPrefix(s, "\n"):
		s, openedLine = s[1:], true
	}
	atLineStart := l.atLineStart || openedLine
	skippedLines := strings.Count(raw[:len(raw)-len(s)], "\n")
	if trimAfter {
		s = strings.TrimRight(s, " \t\r\n")
	} else if l.opts.LstripBlocks && !keepBefore && next.stripsLeadingWhitespace() {
		if i := strings.LastIndexByte(s, '\n'); i >= 0 {
			if strings.TrimLeft(s[i+1:], " \t") == "" {
				s = s[:i+1]
			}
		} else if atLineStart && strings.TrimLeft(s, " \t") == "" {
			s = ""
		}
	}
	if s == "" {
		l.atLineStart = atLineStart
	} else {
		l.atLineStart = strings.HasSuffix(s, "\n")
	}
	if s != "" {
		pos := l.pos()
		pos.Line += skippedLines
		if skippedLines > 0 {
			pos.Col = 1
		}
		l.emit(token{kind: tokText, val: s, pos: pos})
	}
}

func (l *lexer) lexComment() error {
	start := l.pos()
	l.advance(len(l.delims.CommentStart))
	if l.off < len(l.src) && (l.src[l.off] == '-' || l.src[l.off] == '+') {
		l.advance(1)
	}
	i := strings.Index(l.src[l.off:], l.delims.CommentEnd)
	if i < 0 {
		return &Error{Pos: start, Msg: "unterminated comment; expected " + l.delims.CommentEnd}
	}
	trimAfter := i > 0 && l.src[l.off+i-1] == '-'
	// `+#}` is the explicit opposite: it keeps the newline that
	// trim_blocks would otherwise eat. A comment takes both markers, as
	// a block tag does, and only the `-` was read.
	keepAfter := i > 0 && l.src[l.off+i-1] == '+'
	l.advance(i + len(l.delims.CommentEnd))
	l.trimNextText = trimAfter
	l.keepNextText = keepAfter
	return nil
}

// lexBlock handles a `{% ... %}` tag, including the two that swallow their
// bodies whole: raw and verbatim.
func (l *lexer) lexBlock() error {
	if name, ok := l.peekTagName(); ok && (name == "raw" || name == "verbatim") {
		return l.lexRaw(name)
	}
	return l.lexTag(l.delims.BlockStart, l.delims.BlockEnd, tokTagStart, tokTagEnd)
}

// peekTagName reads the first word inside a `{% ... %}` without consuming.
func (l *lexer) peekTagName() (string, bool) {
	i := l.off + len(l.delims.BlockStart)
	if i < len(l.src) && (l.src[i] == '-' || l.src[i] == '+') {
		i++
	}
	for i < len(l.src) && (l.src[i] == ' ' || l.src[i] == '\t') {
		i++
	}
	start := i
	for i < len(l.src) && (isNameByte(l.src[i]) || (i > start && l.src[i] >= '0' && l.src[i] <= '9')) {
		i++
	}
	if start == i {
		return "", false
	}
	return l.src[start:i], true
}

// lexRaw copies the body of a raw block verbatim.
func (l *lexer) lexRaw(name string) error {
	start := l.pos()
	i := strings.Index(l.src[l.off:], l.delims.BlockEnd)
	if i < 0 {
		return &Error{Pos: start, Msg: "unterminated " + name + " tag"}
	}
	trimAfterOpen := i > 0 && l.src[l.off+i-1] == '-'
	l.advance(i + len(l.delims.BlockEnd))

	endTag := "end" + name
	body, consumed, trimBeforeClose, trimAfterClose, ok := findEndTag(l.src[l.off:], l.delims, endTag)
	if !ok {
		return &Error{Pos: start, Msg: "unterminated " + name + " tag; expected {% " + endTag + " %}"}
	}
	if trimAfterOpen {
		body = strings.TrimLeft(body, " \t\r\n")
	}
	if trimBeforeClose {
		body = strings.TrimRight(body, " \t\r\n")
	} else if l.opts.LstripBlocks {
		// `{% endraw %}` is a block tag like any other, so the
		// whitespace running from a line start to it is stripped. The
		// body is emitted verbatim, which is the point of raw, and this
		// is not part of the body: it belongs to the closing tag's line.
		if i := strings.LastIndexByte(body, '\n'); i >= 0 {
			if strings.TrimLeft(body[i+1:], " \t") == "" {
				body = body[:i+1]
			}
		}
	}
	if body != "" {
		l.emit(token{kind: tokText, val: body, pos: l.pos()})
	}
	l.atLineStart = strings.HasSuffix(body, "\n")
	l.advance(consumed)
	l.trimNextText = trimAfterClose
	return nil
}

// findEndTag scans for the matching `{% endX %}`, honouring nesting.
func findEndTag(src string, d Delimiters, endTag string) (body string, consumed int, trimBefore, trimAfter, ok bool) {
	depth := 0
	i := 0
	for i < len(src) {
		j := strings.Index(src[i:], d.BlockStart)
		if j < 0 {
			return "", 0, false, false, false
		}
		j += i
		// The search for the closing delimiter starts past the opening
		// one, because the two overlap: the default `{%` and `%}` share a
		// `%`, so scanning from j finds the opener's own second byte and
		// produces an end offset before the start of the tag body.
		after := j + len(d.BlockStart)
		if after > len(src) {
			return "", 0, false, false, false
		}
		k := strings.Index(src[after:], d.BlockEnd)
		if k < 0 {
			return "", 0, false, false, false
		}
		k += after
		inner := strings.TrimSpace(strings.Trim(src[j+len(d.BlockStart):k], "-"))
		word := inner
		if sp := strings.IndexAny(inner, " \t"); sp >= 0 {
			word = inner[:sp]
		}
		open := strings.TrimPrefix(endTag, "end")
		switch word {
		case open:
			depth++
		case endTag:
			if depth == 0 {
				trimBefore = src[j+len(d.BlockStart)] == '-'
				trimAfter = src[k-1] == '-'
				return src[:j], k + len(d.BlockEnd), trimBefore, trimAfter, true
			}
			depth--
		}
		i = k + len(d.BlockEnd)
	}
	return "", 0, false, false, false
}

// lexTag tokenizes the expression inside a `{{ }}` or `{% %}`.
func (l *lexer) lexTag(open, close string, openKind, closeKind tokenKind) error {
	start := l.pos()
	l.bracketDepth = 0
	l.emit(token{kind: openKind, val: open, pos: start})
	l.advance(len(open))
	if l.off < len(l.src) && (l.src[l.off] == '-' || l.src[l.off] == '+') {
		l.advance(1)
	}

	for {
		l.skipTagSpace()
		if l.off >= len(l.src) {
			return &Error{Pos: start, Msg: "unterminated tag; expected " + close}
		}
		// A dict or set literal's closing `}` is indistinguishable from
		// the first byte of `}}` by lookahead alone, so the close
		// delimiter is only a candidate once every `(`, `[`, and `{`
		// opened inside the tag has been closed.
		if l.bracketDepth == 0 {
			// The closing delimiter, with or without a whitespace-control
			// marker. `-` strips what follows; `+` is its opposite and
			// keeps what follows even when trim_blocks would have eaten
			// it.
			if (l.src[l.off] == '-' || l.src[l.off] == '+') && strings.HasPrefix(l.src[l.off+1:], close) {
				marker := l.src[l.off]
				l.advance(1 + len(close))
				l.emit(token{kind: closeKind, val: close, pos: l.pos()})
				l.trimNextText = marker == '-'
				l.keepNextText = marker == '+'
				return nil
			}
			if strings.HasPrefix(l.src[l.off:], close) {
				l.advance(len(close))
				l.emit(token{kind: closeKind, val: close, pos: l.pos()})
				return nil
			}
		}
		if err := l.lexOne(); err != nil {
			return err
		}
	}
}

func (l *lexer) skipTagSpace() {
	for l.off < len(l.src) {
		switch l.src[l.off] {
		case ' ', '\t', '\r', '\n':
			l.advance(1)
		default:
			return
		}
	}
}

func isNameByte(c byte) bool {
	return c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c >= utf8.RuneSelf
}

func (l *lexer) lexOne() error {
	p := l.pos()
	c := l.src[l.off]

	switch {
	case isNameByte(c):
		start := l.off
		for l.off < len(l.src) {
			ch := l.src[l.off]
			if isNameByte(ch) || (ch >= '0' && ch <= '9') {
				l.advance(1)
				continue
			}
			break
		}
		l.emit(token{kind: tokName, val: l.src[start:l.off], pos: p})
		return nil

	case c >= '0' && c <= '9':
		return l.lexNumber(p)

	case c == '\'' || c == '"':
		return l.lexString(p)
	}

	// Multi-character operators first, longest match.
	for _, op := range []string{"//", "**", "==", "!=", "<=", ">=", "and", "or"} {
		if strings.HasPrefix(l.src[l.off:], op) {
			l.advance(len(op))
			l.emit(token{kind: tokOp, val: op, pos: p})
			return nil
		}
	}
	if strings.ContainsRune("+-*/%~<>=|.,:()[]{}!", rune(c)) {
		switch c {
		case '(', '[', '{':
			l.bracketDepth++
		case ')', ']', '}':
			// A stray closing bracket is a parse error the parser reports
			// with the token in hand; going negative here would make the
			// close-delimiter check ignore a real `}}` forever.
			if l.bracketDepth > 0 {
				l.bracketDepth--
			}
		}
		l.advance(1)
		l.emit(token{kind: tokOp, val: string(c), pos: p})
		return nil
	}

	r, _ := utf8.DecodeRuneInString(l.src[l.off:])
	if unicode.IsSpace(r) {
		l.advance(1)
		return nil
	}
	return &Error{Pos: p, Msg: fmt.Sprintf("unexpected character %q in an expression", string(r))}
}

func (l *lexer) lexNumber(p Pos) error {
	start := l.off
	isFloat := false
	for l.off < len(l.src) {
		c := l.src[l.off]
		switch {
		case c >= '0' && c <= '9' || c == '_':
			l.advance(1)
		case c == '.':
			// A dot followed by a digit continues the number; a dot
			// followed by a name is attribute access on an integer,
			// which Jinja allows as `1.real` but SLS trees never use.
			if l.off+1 < len(l.src) && l.src[l.off+1] >= '0' && l.src[l.off+1] <= '9' && !isFloat {
				isFloat = true
				l.advance(1)
				continue
			}
			goto done
		case c == 'e' || c == 'E':
			n := byte(0)
			if l.off+1 < len(l.src) {
				n = l.src[l.off+1]
			}
			if n >= '0' && n <= '9' {
				isFloat = true
				l.advance(2)
				continue
			}
			if (n == '+' || n == '-') && l.off+2 < len(l.src) && l.src[l.off+2] >= '0' && l.src[l.off+2] <= '9' {
				isFloat = true
				l.advance(3)
				continue
			}
			goto done
		default:
			goto done
		}
	}
done:
	text := strings.ReplaceAll(l.src[start:l.off], "_", "")
	if isFloat {
		var f float64
		if _, err := fmt.Sscanf(text, "%g", &f); err != nil {
			return &Error{Pos: p, Msg: fmt.Sprintf("invalid number %q", text)}
		}
		l.emit(token{kind: tokFloat, val: text, num: f, pos: p})
		return nil
	}
	var n int64
	if _, err := fmt.Sscanf(text, "%d", &n); err != nil {
		return &Error{Pos: p, Msg: fmt.Sprintf("invalid number %q", text)}
	}
	l.emit(token{kind: tokInt, val: text, num: n, pos: p})
	return nil
}

func (l *lexer) lexString(p Pos) error {
	quote := l.src[l.off]
	l.advance(1)
	var b strings.Builder
	for {
		if l.off >= len(l.src) {
			return &Error{Pos: p, Msg: "unterminated string literal"}
		}
		c := l.src[l.off]
		if c == quote {
			l.advance(1)
			l.emit(token{kind: tokString, val: b.String(), pos: p})
			return nil
		}
		if c == '\\' && l.off+1 < len(l.src) {
			l.advance(1)
			e := l.src[l.off]
			l.advance(1)
			switch e {
			case 'n':
				b.WriteByte('\n')
			case 't':
				b.WriteByte('\t')
			case 'r':
				b.WriteByte('\r')
			case '\\':
				b.WriteByte('\\')
			case '\'':
				b.WriteByte('\'')
			case '"':
				b.WriteByte('"')
			case '0':
				b.WriteByte(0)
			case 'x', 'u', 'U':
				n := map[byte]int{'x': 2, 'u': 4, 'U': 8}[e]
				if l.off+n > len(l.src) {
					return &Error{Pos: p, Msg: "truncated escape in a string literal"}
				}
				var v uint32
				if _, err := fmt.Sscanf(l.src[l.off:l.off+n], "%x", &v); err != nil {
					return &Error{Pos: p, Msg: "invalid escape in a string literal"}
				}
				l.advance(n)
				if e == 'x' {
					b.WriteByte(byte(v))
				} else {
					b.WriteRune(rune(v))
				}
			default:
				b.WriteByte('\\')
				b.WriteByte(e)
			}
			continue
		}
		b.WriteByte(c)
		l.advance(1)
	}
}
