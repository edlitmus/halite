package yaml

import (
	"github.com/halostat/halostat/internal/value"
)

// parseFlow reads a flow collection: `[1, 2, 3]` or `{a: 1, b: 2}`,
// nested to any depth. Flow collections appear throughout Salt trees in
// requisite lists and in inline pillar data.
func (p *parser) parseFlow() (any, error) {
	if err := p.enter(); err != nil {
		return nil, err
	}
	defer p.leave()

	switch p.peek() {
	case '[':
		return p.parseFlowSeq()
	case '{':
		return p.parseFlowMap()
	}
	return nil, p.err("expected a flow collection")
}

func (p *parser) parseFlowSeq() ([]any, error) {
	openPos := p.pos()
	p.next()
	if err := p.count(); err != nil {
		return nil, err
	}
	items := []any{}
	for {
		if err := p.skipFlowBlank(); err != nil {
			return nil, err
		}
		if p.eof() {
			return nil, p.errAt(openPos, "unterminated flow sequence; expected `]`")
		}
		if p.peek() == ']' {
			p.next()
			return items, nil
		}
		if p.peek() == ',' {
			// A trailing comma before `]` is fine and is handled above;
			// a comma where an entry should be is an empty entry, which
			// is how `[ , a ]` and `[ a, , b ]` are wrong.
			return nil, p.err("a flow sequence entry is missing before this `,`")
		}
		// Inside a sequence, `a: 1` without braces is a single-pair
		// mapping, which YAML permits and Salt trees use.
		v, err := p.parseFlowNode(true)
		if err != nil {
			return nil, err
		}
		items = append(items, v)

		if err := p.skipFlowBlank(); err != nil {
			return nil, err
		}
		switch p.peek() {
		case ',':
			p.next()
		case ']':
			p.next()
			return items, nil
		default:
			if p.eof() {
				return nil, p.errAt(openPos, "unterminated flow sequence; expected `]`")
			}
			return nil, p.err("expected `,` or `]` in a flow sequence, found %q", string(p.peek()))
		}
	}
}

func (p *parser) parseFlowMap() (*value.Map, error) {
	openPos := p.pos()
	p.next()
	if err := p.count(); err != nil {
		return nil, err
	}
	m := value.NewMap(4)
	m.Pos = openPos
	var merges []mergeRecord

	for {
		if err := p.skipFlowBlank(); err != nil {
			return nil, err
		}
		if p.eof() {
			return nil, p.errAt(openPos, "unterminated flow mapping; expected `}`")
		}
		if p.peek() == '}' {
			p.next()
			break
		}
		if p.peek() == ',' {
			return nil, p.err("a flow mapping entry is missing before this `,`")
		}

		keyPos := p.pos()
		if p.peek() == '[' || p.peek() == '{' {
			return nil, p.errAt(keyPos, "a mapping or sequence cannot be used as a key")
		}
		// Not asKey: a plain scalar in a flow mapping may span lines as an
		// entry with no value, `{foo,\n  bar\n}`. As a key it may not:
		// see the check on the colon below.
		raw, quoted, err := p.parseScalar(0, false, flowInMap)
		if err != nil {
			return nil, err
		}
		var key any
		if quoted {
			key = raw
		} else {
			key = p.resolvePlain(raw, keyPos)
		}

		if err := p.skipFlowBlank(); err != nil {
			return nil, err
		}
		var val any
		var valPos value.Pos
		if p.peek() == ':' && p.line != keyPos.Line {
			// An implicit key and its colon start on one line. YAML 1.2
			// lets the colon follow on the next, and this comment used to
			// say `{foo\n: bar}` was valid YAML; PyYAML 6.0.3 refuses it,
			// and refuses a key that spans lines, `{foo\nbar: baz}`, too.
			// SPEC 10.1 makes PyYAML's the dialect (VJP3/00, VJP3/01).
			// An explicit `? key` is not held to it. DIVERGENCE 5.226.
			return nil, p.errAt(keyPos, "a flow mapping key must be on one line with its `:`; "+
				"join them, or write the key as `? key`")
		}
		if p.peek() == ':' {
			p.next()
			if err := p.skipFlowBlank(); err != nil {
				return nil, err
			}
			valPos = p.pos()
			if p.peek() == ',' || p.peek() == '}' {
				val = nil
			} else {
				// A mapping value is a plain node: the implicit
				// single-pair spelling is only legal inside a sequence,
				// and allowing it here would read `{a: 1 b: 2}` as a
				// nested mapping instead of the error it is.
				val, err = p.parseFlowNode(false)
				if err != nil {
					return nil, err
				}
			}
		} else {
			// `{a, b}` is a set in YAML; halostat has no set type, so the
			// keys take a null value, which is what PyYAML's dict-like
			// loading produces for Salt.
			valPos = keyPos
		}

		if ks, ok := key.(string); ok && ks == mergeKey {
			srcs, err := mergeSources(p, val, valPos)
			if err != nil {
				return nil, err
			}
			merges = append(merges, mergeRecord{at: m.Len(), src: srcs, pos: valPos})
		} else {
			if prev, ok := m.Entry(key); ok {
				e := p.errAt(keyPos, "duplicate mapping key %q", value.KeyString(key))
				e.Related = []Related{{Pos: prev.KeyPos, Msg: "first defined here"}}
				if !p.opts.AllowDuplicateKeys {
					return nil, e
				}
				p.warnings = append(p.warnings, Warning{Kind: WarnDuplicateKey, Pos: keyPos, Msg: e.Msg})
			}
			if err := p.count(); err != nil {
				return nil, err
			}
			m.SetAt(key, val, keyPos, valPos)
		}

		if err := p.skipFlowBlank(); err != nil {
			return nil, err
		}
		switch p.peek() {
		case ',':
			p.next()
		case '}':
			p.next()
			if len(merges) == 0 {
				return m, nil
			}
			return applyMerges(m, merges)
		default:
			if p.eof() {
				return nil, p.errAt(openPos, "unterminated flow mapping; expected `}`")
			}
			return nil, p.err("expected `,` or `}` in a flow mapping, found %q", string(p.peek()))
		}
	}
	if len(merges) == 0 {
		return m, nil
	}
	return applyMerges(m, merges)
}

// parseFlowNode reads one entry inside a flow collection.
//
// allowImplicitPair enables the `a: 1` spelling that YAML permits for a
// single-pair mapping written directly inside a flow sequence.
func (p *parser) parseFlowNode(allowImplicitPair bool) (any, error) {
	// A flow collection has no line-indentation rule of its own here.
	np, err := p.readProps(0)
	if err != nil {
		return nil, err
	}
	if err := p.skipFlowBlank(); err != nil {
		return nil, err
	}
	switch p.peek() {
	case '*':
		if err := refuseAliasProps(p, np); err != nil {
			return nil, err
		}
		v, err := p.parseAlias()
		if err != nil {
			return nil, err
		}
		return p.bind(np, v), nil
	case '[', '{':
		v, err := p.parseFlow()
		if err != nil {
			return nil, err
		}
		k := value.KindSeq
		if _, ok := v.(*value.Map); ok {
			k = value.KindMap
		}
		if err := p.checkCollectionTag(np, k); err != nil {
			return nil, err
		}
		return p.bind(np, v), nil
	}

	pos := p.pos()
	// A bare `-` is a block sequence indicator, and there is no block
	// structure inside a flow collection for it to indicate. `[-]` and
	// `[-, -]` are errors rather than a list holding dashes.
	if p.peek() == '-' && (isFlowIndicator(p.peekAt(1)) || p.peekAt(1) == ' ' ||
		p.peekAt(1) == '\t' || p.peekAt(1) == '\n') {
		return nil, p.err("`-` is a block sequence indicator and has no meaning inside a flow collection")
	}
	// A single-pair entry is only spelled without braces inside a flow
	// sequence, and that is exactly where its key is held to one line.
	mode := flowInMap
	if allowImplicitPair {
		mode = flowInSeq
	}
	raw, quoted, err := p.parseScalar(0, false, mode)
	if err != nil {
		return nil, err
	}
	if err := p.count(); err != nil {
		return nil, err
	}

	// A quoted key leaves the parser on the space before the colon rather
	// than on the colon, and white space between a key and its colon is
	// allowed here as it is in a block mapping.
	if allowImplicitPair && (p.peek() == ' ' || p.peek() == '\t') {
		save := *p
		p.skipSpaces()
		if p.peek() != ':' {
			*p = save
		}
	}

	// `{a: 1, b: 2}` nested as `[{a: 1}]` reaches here only for the
	// scalar; a `:` following it means a single-pair mapping written
	// without braces, which YAML permits inside a flow sequence.
	if allowImplicitPair && p.peek() == ':' &&
		(p.peekAt(1) == ' ' || isFlowIndicator(p.peekAt(1)) || p.peekAt(1) == '\n') {
		p.next()
		if err := p.skipFlowBlank(); err != nil {
			return nil, err
		}
		m := value.NewMap(1)
		m.Pos = pos
		var key any = raw
		if !quoted {
			key = p.resolvePlain(raw, pos)
		}
		var val any
		if p.peek() != ',' && p.peek() != ']' && p.peek() != '}' {
			val, err = p.parseFlowNode(false)
			if err != nil {
				return nil, err
			}
		}
		m.SetAt(key, val, pos, p.pos())
		return p.bind(np, m), nil
	}

	v, err := p.applyTag(np.tag, raw, quoted, pos)
	if err != nil {
		return nil, err
	}
	return p.bind(np, v), nil
}

// skipFlowBlank crosses whitespace, line breaks, and comments inside a
// flow collection, where a line break carries no structural meaning.
func (p *parser) skipFlowBlank() error {
	for !p.eof() {
		switch c := p.peek(); {
		case c == ' ' || c == '\n':
			p.next()
		case c == '\t':
			if p.atIndentation() {
				return p.err("tab character used for indentation; YAML permits only spaces")
			}
			p.next()
		case c == '#':
			if !p.commentStart() {
				// `a,#x` is not a comment: YAML needs white space in
				// front of a `#` for it to start one, so this is content
				// where none can go.
				return p.err("a `#` starts a comment only at the start of a line or after white space")
			}
			p.skipLine()
		default:
			// A document marker in column zero ends the document, and a
			// flow collection cannot run across that: PyYAML refuses it,
			// and halostat read `---` inside `[ ]` as an entry (N782).
			// DIVERGENCE 5.226.
			if p.atDocStart() || p.atDocEnd() {
				return p.err("a flow collection is not closed before a document marker in column zero")
			}
			return nil
		}
	}
	return nil
}
