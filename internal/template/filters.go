package template

import (
	"fmt"
	"math"
	"math/big"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"

	"github.com/halostat/halostat/internal/value"
)

// FilterContext gives a filter the render state it needs: the position for
// diagnostics and the keyed random source.
type FilterContext struct {
	r   *renderer
	Pos Pos
}

// Rand returns the render's random source, keyed per SPEC section 10.2.4
// and DIVERGENCE 5.799.
func (fc *FilterContext) Rand() *randSource { return &randSource{fc.r} }

type randSource struct{ r *renderer }

func (rs *randSource) Intn(n int) int {
	if n <= 0 {
		return 0
	}
	return rs.r.rnd.Intn(n)
}

// Str renders a value the way `{{ }}` does, honouring undefined mode.
func (fc *FilterContext) Str(v any) (string, error) { return fc.r.toStrErr(v, fc.Pos) }

// Errorf builds a positioned error.
func (fc *FilterContext) Errorf(format string, args ...any) error {
	return errorf(fc.Pos, format, args...)
}

// FilterFunc is one filter. Filters receive the piped value first, then
// the arguments written at the call site.
type FilterFunc func(fc *FilterContext, v any, args []any, kwargs map[string]any) (any, error)

// applyFilter runs one filter of a chain.
func (r *renderer) applyFilter(f *FilterExpr, obj any) (any, error) {
	fn, ok := r.env.filters[f.Name]
	if !ok {
		return nil, errorf(f.Pos(), "unknown filter %q", f.Name)
	}
	args := make([]any, 0, len(f.Args))
	for _, a := range f.Args {
		v, err := r.eval(a)
		if err != nil {
			return nil, err
		}
		args = append(args, v)
	}
	kwargs := map[string]any{}
	for _, kw := range f.Kwargs {
		v, err := r.eval(kw.Val)
		if err != nil {
			return nil, err
		}
		kwargs[kw.Name] = v
	}
	fc := &FilterContext{r: r, Pos: f.Pos()}
	out, err := fn(fc, obj, args, kwargs)
	if err != nil {
		if _, ok := err.(*Error); ok {
			return nil, err
		}
		return nil, &Error{Pos: f.Pos(), Msg: err.Error(), Cause: err}
	}
	if !selectsExisting[f.Name] {
		if err := r.chargeResult(out, append([]any{obj}, args...), f.Name, f.Pos()); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func standardFilters() map[string]FilterFunc {
	f := map[string]FilterFunc{}
	addCoreFilters(f)
	addSequenceFilters(f)
	addSaltFilters(f)
	return f
}

func addCoreFilters(f map[string]FilterFunc) {
	f["abs"] = func(fc *FilterContext, v any, _ []any, _ map[string]any) (any, error) {
		if i, ok := asInt(v); ok {
			if i < 0 {
				return -i, nil
			}
			return i, nil
		}
		if fl, ok := asFloat(v); ok {
			return math.Abs(fl), nil
		}
		return nil, fc.Errorf("abs expects a number, found %s", typeName(v))
	}

	f["attr"] = func(fc *FilterContext, v any, args []any, _ map[string]any) (any, error) {
		if len(args) != 1 {
			return nil, fc.Errorf("attr takes one argument")
		}
		name, ok := args[0].(string)
		if !ok {
			return nil, fc.Errorf("attr takes a string")
		}
		return fc.r.getAttr(v, name, fc.Pos)
	}

	f["capitalize"] = strFilter("capitalize", capitalize)
	f["lower"] = strFilter("lower", strings.ToLower)
	f["upper"] = strFilter("upper", strings.ToUpper)
	f["title"] = strFilter("title", titleCase)
	f["trim"] = func(fc *FilterContext, v any, args []any, kwargs map[string]any) (any, error) {
		s, err := fc.Str(v)
		if err != nil {
			return nil, err
		}
		if chars, ok := argString(args, kwargs, 0, "chars"); ok {
			return strings.Trim(s, chars), nil
		}
		return strings.TrimSpace(s), nil
	}
	f["striptags"] = strFilter("striptags", stripTags)

	f["string"] = func(fc *FilterContext, v any, _ []any, _ map[string]any) (any, error) {
		return fc.Str(v)
	}

	f["int"] = func(fc *FilterContext, v any, args []any, kwargs map[string]any) (any, error) {
		def, hasDef := arg(args, kwargs, 0, "default")
		base := int64(10)
		if b, ok := arg(args, kwargs, 1, "base"); ok {
			base, _ = asInt(b)
		}
		if n, ok := toInt(v, int(base)); ok {
			return n, nil
		}
		if hasDef {
			return def, nil
		}
		return int64(0), nil
	}

	f["float"] = func(fc *FilterContext, v any, args []any, kwargs map[string]any) (any, error) {
		if fl, ok := asFloat(v); ok {
			return fl, nil
		}
		if s, ok := v.(string); ok {
			if fl, err := strconv.ParseFloat(strings.TrimSpace(s), 64); err == nil {
				return fl, nil
			}
		}
		if def, ok := arg(args, kwargs, 0, "default"); ok {
			return def, nil
		}
		return 0.0, nil
	}

	// round is Jinja's do_round: `common` is Python's round(value,
	// precision), and `ceil` and `floor` are math.ceil and math.floor of
	// value * 10**precision, over 10**precision.
	//
	// `common` was math.Round(x*10^p)/10^p: half away from zero, over a
	// product that is itself rounded. Python's round is half to even, on
	// the float's exact binary value, and an integer stays an integer. So
	// 2.5 gave 3.0 where Jinja gives 2.0, 2.675 gave 2.68 where 2.675 is
	// really 2.67499... and Jinja gives 2.67, and `5 | round` gave 5.0
	// where Jinja gives 5 (issue 321, M-52; captured from jinja2 3.1.2).
	f["round"] = func(fc *FilterContext, v any, args []any, kwargs map[string]any) (any, error) {
		x, ok := asFloat(v)
		if !ok {
			return nil, fc.Errorf("round expects a number, found %s", typeName(v))
		}
		precision := int64(0)
		if p, ok := arg(args, kwargs, 0, "precision"); ok {
			precision, _ = asInt(p)
		}
		method := "common"
		if m, ok := argString(args, kwargs, 1, "method"); ok {
			method = m
		}
		mul := math.Pow(10, float64(precision))
		switch method {
		case "ceil":
			return math.Ceil(x*mul) / mul, nil
		case "floor":
			return math.Floor(x*mul) / mul, nil
		case "common":
			if n, isInt := pyRoundInt(v, precision); isInt {
				return n, nil
			}
			return pyRoundFloat(x, precision), nil
		}
		return nil, fc.Errorf("round method must be common, ceil, or floor")
	}

	// `default` is the escape hatch for an optional value and must accept
	// an undefined without the strict-mode error firing.
	def := func(fc *FilterContext, v any, args []any, kwargs map[string]any) (any, error) {
		fallback, hasFallback := arg(args, kwargs, 0, "default_value")
		if !hasFallback {
			fallback = ""
		}
		boolean := false
		if b, ok := arg(args, kwargs, 1, "boolean"); ok {
			boolean = truthy(b)
		}
		if IsUndefined(v) {
			return fallback, nil
		}
		if boolean && !truthy(v) {
			return fallback, nil
		}
		return v, nil
	}
	f["default"] = def
	f["d"] = def

	f["length"] = lengthFilter
	f["count"] = lengthFilter

	f["escape"] = strFilter("escape", htmlEscape)
	f["e"] = strFilter("escape", htmlEscape)
	f["forceescape"] = strFilter("forceescape", htmlEscape)
	// Output is not HTML, so `safe` is the identity. It is present so a
	// tree carrying it renders.
	f["safe"] = func(_ *FilterContext, v any, _ []any, _ map[string]any) (any, error) { return v, nil }

	f["format"] = func(fc *FilterContext, v any, args []any, kwargs map[string]any) (any, error) {
		s, err := fc.Str(v)
		if err != nil {
			return nil, err
		}
		if err := checkArgs(fc, "format", args, kwargs); err != nil {
			return nil, err
		}
		out, err := pyPercent(s, args, kwargs, fc.r.opts.MaxOutput)
		if err != nil {
			return nil, fc.Errorf("format: %v", err)
		}
		return out, nil
	}

	f["indent"] = func(fc *FilterContext, v any, args []any, kwargs map[string]any) (any, error) {
		s, err := fc.Str(v)
		if err != nil {
			return nil, err
		}
		// Jinja's `width` is a column count by default, but it accepts a
		// literal string too — `indent(width='>>> ')` prefixes every
		// indented line with the string as written rather than that many
		// spaces, which is how a tree marks up a diff or a quoted block.
		//
		// A numeric width is Python's `" " * width`, so a negative one is
		// no indent at all rather than the panic strings.Repeat raised.
		// The pad is built only once the result has been measured.
		// Nothing measured it before: with MaxOutput at 1000,
		// indent(width=2000)|length was 2003, because only what is
		// written is charged to the output budget, and a width of ten
		// billion was ten gigabytes of spaces before anything looked.
		pad, padLen, spaces := "", int64(4), true
		if w, ok := arg(args, kwargs, 0, "width"); ok {
			if str, ok := w.(string); ok {
				pad, padLen, spaces = str, int64(len(str)), false
			} else if n, ok := asInt(w); ok {
				padLen = max(n, 0)
			}
		}
		first := false
		if b, ok := arg(args, kwargs, 1, "first"); ok {
			first = truthy(b)
		}
		blank := false
		if b, ok := arg(args, kwargs, 2, "blank"); ok {
			blank = truthy(b)
		}
		lines := strings.Split(s, "\n")
		padded := func(i int, ln string) bool {
			return (i > 0 || first) && (ln != "" || blank)
		}
		// The result is the input plus one pad per indented line, and a
		// long pad on many lines multiplies: a 1 KiB string pad over a
		// megabyte of newlines is a gigabyte. A pad on no line costs
		// nothing, as in Jinja, so a wide indent of one line is fine.
		var count int64
		for i, ln := range lines {
			if padded(i, ln) {
				count++
			}
		}
		if count == 0 {
			return s, nil
		}
		if !mulWithin(padLen, count, fc.r.opts.MaxOutput-int64(len(s))) {
			return nil, fc.Errorf("indent would exceed the %d byte output limit", fc.r.opts.MaxOutput)
		}
		if spaces {
			pad = strings.Repeat(" ", int(padLen))
		}
		for i, ln := range lines {
			if padded(i, ln) {
				lines[i] = pad + ln
			}
		}
		return strings.Join(lines, "\n"), nil
	}

	f["center"] = func(fc *FilterContext, v any, args []any, kwargs map[string]any) (any, error) {
		s, err := fc.Str(v)
		if err != nil {
			return nil, err
		}
		width := int64(80)
		if w, ok := arg(args, kwargs, 0, "width"); ok {
			width, _ = asInt(w)
		}
		// Python's str.center returns the string unchanged for a width
		// at or below its length, negative included, and the padding is
		// otherwise refused before it is built if it would be larger
		// than a render may write.
		gap := width - int64(len([]rune(s)))
		if gap <= 0 {
			return s, nil
		}
		if err := fc.r.checkBytes(gap+int64(len(s)), "center", fc.Pos); err != nil {
			return nil, err
		}
		left := gap / 2
		return strings.Repeat(" ", int(left)) + s + strings.Repeat(" ", int(gap-left)), nil
	}

	f["truncate"] = func(fc *FilterContext, v any, args []any, kwargs map[string]any) (any, error) {
		s, err := fc.Str(v)
		if err != nil {
			return nil, err
		}
		length := int64(255)
		if l, ok := arg(args, kwargs, 0, "length"); ok {
			length, _ = asInt(l)
		}
		killwords := false
		if b, ok := arg(args, kwargs, 1, "killwords"); ok {
			killwords = truthy(b)
		}
		end := "..."
		if e, ok := argString(args, kwargs, 2, "end"); ok {
			end = e
		}
		// Jinja asserts length >= len(end) before anything else, so a
		// length shorter than the ellipsis is an error under Salt too.
		// Here it was worse than an error: truncate(-9223372036854775807)
		// wrapped the subtraction below to a huge positive cut and
		// sliced past the end of the string, which panicked.
		endLen := int64(len([]rune(end)))
		if length < endLen {
			return nil, fc.Errorf("truncate expects a length of at least %d, the length of its end string, got %d", endLen, length)
		}
		rs := []rune(s)
		if int64(len(rs)) <= length {
			return s, nil
		}
		cut := int(length - endLen)
		out := string(rs[:cut])
		if !killwords {
			if i := strings.LastIndexByte(out, ' '); i > 0 {
				out = out[:i]
			}
		}
		return out + end, nil
	}

	f["wordcount"] = func(fc *FilterContext, v any, _ []any, _ map[string]any) (any, error) {
		s, err := fc.Str(v)
		if err != nil {
			return nil, err
		}
		return int64(len(strings.Fields(s))), nil
	}

	f["wordwrap"] = func(fc *FilterContext, v any, args []any, kwargs map[string]any) (any, error) {
		s, err := fc.Str(v)
		if err != nil {
			return nil, err
		}
		width := int64(79)
		if w, ok := arg(args, kwargs, 0, "width"); ok {
			width, _ = asInt(w)
		}
		return wordwrap(s, int(width)), nil
	}

	f["replace"] = func(fc *FilterContext, v any, args []any, kwargs map[string]any) (any, error) {
		s, err := fc.Str(v)
		if err != nil {
			return nil, err
		}
		old, ok1 := argString(args, kwargs, 0, "old")
		nw, ok2 := argString(args, kwargs, 1, "new")
		if !ok1 || !ok2 {
			return nil, fc.Errorf("replace takes two string arguments")
		}
		count := -1
		if n, ok := arg(args, kwargs, 2, "count"); ok {
			if i, ok := asInt(n); ok {
				count = int(i)
			}
		}
		if !replaceWithin(s, old, nw, count, fc.r.opts.MaxOutput) {
			return nil, fc.Errorf("replace would exceed the %d byte output limit", fc.r.opts.MaxOutput)
		}
		return strings.Replace(s, old, nw, count), nil
	}

	f["filesizeformat"] = func(fc *FilterContext, v any, args []any, kwargs map[string]any) (any, error) {
		n, ok := asFloat(v)
		if !ok {
			return nil, fc.Errorf("filesizeformat expects a number")
		}
		binary := false
		if b, ok := arg(args, kwargs, 0, "binary"); ok {
			binary = truthy(b)
		}
		return humanSize(n, binary), nil
	}

	f["pprint"] = func(fc *FilterContext, v any, _ []any, _ map[string]any) (any, error) {
		if _, err := fc.r.checkValue(v, "pprint", fc.Pos); err != nil {
			return nil, err
		}
		return reprValue(v), nil
	}

	f["tojson"] = jsonFilter
	f["json"] = saltJSONFilter
	f["to_json"] = jsonFilter

	f["urlencode"] = func(fc *FilterContext, v any, _ []any, _ map[string]any) (any, error) {
		s, err := fc.Str(v)
		if err != nil {
			return nil, err
		}
		return urlEncode(s), nil
	}

	f["xmlattr"] = func(fc *FilterContext, v any, args []any, kwargs map[string]any) (any, error) {
		m, ok := v.(*value.Map)
		if !ok {
			return nil, fc.Errorf("xmlattr expects a mapping")
		}
		if _, err := fc.r.checkValue(m, "xmlattr", fc.Pos); err != nil {
			return nil, err
		}
		var b strings.Builder
		for _, e := range m.Entries() {
			if e.Val == nil || IsUndefined(e.Val) {
				continue
			}
			b.WriteByte(' ')
			b.WriteString(value.KeyString(e.Key))
			b.WriteString(`="`)
			b.WriteString(htmlEscape(renderValue(e.Val)))
			b.WriteByte('"')
		}
		return b.String(), nil
	}
}

func lengthFilter(fc *FilterContext, v any, _ []any, _ map[string]any) (any, error) {
	v = untuple(v)

	switch t := v.(type) {
	case string:
		return int64(len([]rune(t))), nil
	case []any:
		return int64(len(t)), nil
	case *value.Map:
		return int64(t.Len()), nil
	case map[string]any:
		return int64(len(t)), nil
	case nil:
		return int64(0), nil
	case Undefined:
		if err := fc.r.undefinedError(t, fc.Pos); err != nil {
			return nil, err
		}
		return int64(0), nil
	}
	return nil, fc.Errorf("length expects a string, sequence, or mapping, found %s", typeName(v))
}

func jsonFilter(fc *FilterContext, v any, args []any, kwargs map[string]any) (any, error) {
	indent := int64(0)
	if i, ok := arg(args, kwargs, 0, "indent"); ok {
		indent, _ = asInt(i)
	}
	// Spaced separators, because Python's json.dumps spaces them by
	// default and Jinja's tojson inherits that. A tree writing JSON into a
	// file through this filter produced spaced output under Salt, and
	// compact output here would make the file differ on the first run
	// after a migration.
	if err := checkIndented(fc, v, indent, "tojson"); err != nil {
		return nil, err
	}
	b, err := value.EncodeJSONSpaced(stripUndefined(v), int(indent), true)
	if err != nil {
		return nil, fc.Errorf("tojson: %v", err)
	}
	out := saltJSONEscape(string(b))
	if err := fc.r.checkBytes(int64(len(out)), "tojson", fc.Pos); err != nil {
		return nil, err
	}
	return out, nil
}

// saltJSONEscape is what Salt's `tojson` does to json.dumps's output.
//
// Salt replaces Jinja's filter with its own (salt/utils/jinja.py, 3007.1):
// json.dumps with `ensure_ascii` on, then `<`, `>`, `&` and `'` replaced
// with `\u003c`, `\u003e`, `\u0026` and `\u0027`, so that the output is
// safe inside HTML and inside a single-quoted YAML or shell string. Neither
// was done here, so `"</script>" | tojson` and `"é" | tojson` rendered
// differently from Salt, and a file written through them differed on the
// first run after a migration (issue 321, M-52). Non-ASCII can only stand
// inside a JSON string, so escaping it over the whole text is what
// ensure_ascii does; above the BMP it is a UTF-16 surrogate pair, as
// Python writes it.
func saltJSONEscape(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '<':
			b.WriteString(`\u003c`)
		case r == '>':
			b.WriteString(`\u003e`)
		case r == '&':
			b.WriteString(`\u0026`)
		case r == '\'':
			b.WriteString(`\u0027`)
		case r > 0xffff:
			r1, r2 := utf16.EncodeRune(r)
			fmt.Fprintf(&b, `\u%04x\u%04x`, r1, r2)
		case r > 0x7e:
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// saltJSONFilter is Salt's `json`, which is not Jinja's `tojson`.
//
// `salt/utils/jinja.py`'s `format_json` is
// `json.dumps(value, sort_keys=True, indent=None).strip()`, and the
// `sort_keys=True` is the whole difference: `tojson` writes a mapping in
// the order it was built, this one writes it in key order. A tree that
// renders a config file through `|json` produced sorted output under
// Salt, so writing insertion order here would make the file differ on
// the first run after a migration -- for the same reason `tojson` spaces
// its separators. Both are reachable, because both exist in Salt.
//
// `sort_keys` and `indent` are parameters there, so they are here.
func saltJSONFilter(fc *FilterContext, v any, args []any, kwargs map[string]any) (any, error) {
	indent := int64(0)
	if i, ok := arg(args, kwargs, 1, "indent"); ok {
		indent, _ = asInt(i)
	}
	sortKeys := true
	if sk, ok := arg(args, kwargs, 0, "sort_keys"); ok {
		sortKeys = truthy(sk)
	}
	if err := checkIndented(fc, v, indent, "json"); err != nil {
		return nil, err
	}
	out := stripUndefined(v)
	if sortKeys {
		out = sortMapKeys(out)
	}
	b, err := value.EncodeJSONSpaced(out, int(indent), true)
	if err != nil {
		return nil, fc.Errorf("json: %v", err)
	}
	if err := fc.r.checkBytes(int64(len(b)), "json", fc.Pos); err != nil {
		return nil, err
	}
	// Salt strips the result, which matters only with an indent.
	return strings.TrimSpace(string(b)), nil
}

// checkIndented measures a value before it is encoded with an indent,
// and refuses one whose indentation alone would pass the output limit.
// The encoder pads each item with indent spaces for every container
// around it, so a value a thousand deep with an indent of a thousand is
// a gigabyte of spaces from a few kilobytes of value; an indent of ten
// billion was a single allocation of that many bytes, whatever the
// value. What is left, the escapes the encoders add to the contents, is
// at most a small multiple of the contents, and the encoded result is
// held to the output limit once it is built.
func checkIndented(fc *FilterContext, v any, indent int64, what string) error {
	sh, err := fc.r.checkValue(v, what, fc.Pos)
	if err != nil {
		return err
	}
	if indent > 0 && !mulWithin(indent, sh.pad, fc.r.opts.MaxOutput-sh.bytes) {
		return fc.Errorf("%s: an indent of %d would exceed the %d byte output limit", what, indent, fc.r.opts.MaxOutput)
	}
	return nil
}

// checkArgs measures the arguments a format string will render.
func checkArgs(fc *FilterContext, what string, args []any, kwargs map[string]any) error {
	for _, a := range args {
		if _, err := fc.r.checkValue(a, what, fc.Pos); err != nil {
			return err
		}
	}
	for _, a := range kwargs {
		if _, err := fc.r.checkValue(a, what, fc.Pos); err != nil {
			return err
		}
	}
	return nil
}

// sortMapKeys rewrites every mapping in key order, leaving sequences in
// the order they were built -- `sort_keys` is about mappings, and a list
// that reordered itself would be a different document.
func sortMapKeys(v any) any {
	switch t := v.(type) {
	case *value.Map:
		out := value.NewMap(t.Len())
		for _, k := range t.SortedKeys() {
			if e, ok := t.Entry(k); ok {
				out.SetAt(e.Key, sortMapKeys(e.Val), e.KeyPos, e.ValPos)
			}
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, item := range t {
			out[i] = sortMapKeys(item)
		}
		return out
	}
	return v
}

// stripUndefined replaces undefined markers with null, so that a partly
// built structure still serialises under permissive mode.
func stripUndefined(v any) any {
	v = untuple(v)

	switch t := v.(type) {
	case Undefined:
		return nil
	case *value.Map:
		out := value.NewMap(t.Len())
		for _, e := range t.Entries() {
			out.SetAt(e.Key, stripUndefined(e.Val), e.KeyPos, e.ValPos)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, item := range t {
			out[i] = stripUndefined(item)
		}
		return out
	}
	return v
}

func strFilter(name string, fn func(string) string) FilterFunc {
	return func(fc *FilterContext, v any, _ []any, _ map[string]any) (any, error) {
		s, err := fc.Str(v)
		if err != nil {
			return nil, err
		}
		return fn(s), nil
	}
}

func toInt(v any, base int) (int64, bool) {
	switch t := v.(type) {
	case int64:
		return t, true
	case int:
		return int64(t), true
	case float64:
		return int64(t), true
	case bool:
		if t {
			return 1, true
		}
		return 0, true
	case string:
		s := strings.TrimSpace(t)
		if base != 10 && base != 0 {
			if n, err := strconv.ParseInt(s, base, 64); err == nil {
				return n, true
			}
			return 0, false
		}
		if n, err := strconv.ParseInt(s, 10, 64); err == nil {
			return n, true
		}
		if fl, err := strconv.ParseFloat(s, 64); err == nil {
			return int64(fl), true
		}
	}
	return 0, false
}

func capitalize(s string) string {
	if s == "" {
		return s
	}
	rs := []rune(strings.ToLower(s))
	rs[0] = unicode.ToUpper(rs[0])
	return string(rs)
}

// titleCase is Jinja's `title`, which is not Python's `str.title` and not
// "capitalise after every non-letter" either. A word begins after
// whitespace, a hyphen, or an opening bracket, and nowhere else — so
// `foo's bar` is `Foo's Bar` rather than `Foo'S Bar`, and `foo.bar` is
// `Foo.bar`. Everything after a word's first character is lowercased,
// which is why `FOO BAR` comes out `Foo Bar`.
func titleCase(s string) string {
	var b strings.Builder
	startOfWord := true
	for _, r := range s {
		if isTitleBoundary(r) {
			b.WriteRune(r)
			startOfWord = true
			continue
		}
		if startOfWord {
			b.WriteRune(unicode.ToUpper(r))
			startOfWord = false
			continue
		}
		b.WriteRune(unicode.ToLower(r))
	}
	return b.String()
}

// isTitleBoundary matches Jinja's `([-\s({\[<]+)`.
func isTitleBoundary(r rune) bool {
	switch r {
	case '-', '(', '{', '[', '<':
		return true
	}
	return unicode.IsSpace(r)
}

func swapCase(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsUpper(r) {
			return unicode.ToLower(r)
		}
		return unicode.ToUpper(r)
	}, s)
}

func stripTags(s string) string {
	var b strings.Builder
	depth := 0
	for _, r := range s {
		switch r {
		case '<':
			depth++
		case '>':
			if depth > 0 {
				depth--
			}
		default:
			if depth == 0 {
				b.WriteRune(r)
			}
		}
	}
	return strings.Join(strings.Fields(b.String()), " ")
}

func htmlEscape(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&#34;", "'", "&#39;")
	return r.Replace(s)
}

func urlEncode(s string) string {
	const safe = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.~/"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if strings.IndexByte(safe, c) >= 0 {
			b.WriteByte(c)
			continue
		}
		fmt.Fprintf(&b, "%%%02X", c)
	}
	return b.String()
}

func humanSize(n float64, binary bool) string {
	base := 1000.0
	units := []string{"kB", "MB", "GB", "TB", "PB", "EB", "ZB", "YB"}
	if binary {
		base = 1024.0
		units = []string{"KiB", "MiB", "GiB", "TiB", "PiB", "EiB", "ZiB", "YiB"}
	}
	if n < base {
		return fmt.Sprintf("%d Bytes", int64(n))
	}
	for i, u := range units {
		limit := math.Pow(base, float64(i+2))
		if n < limit || i == len(units)-1 {
			return fmt.Sprintf("%.1f %s", n/math.Pow(base, float64(i+1)), u)
		}
	}
	return fmt.Sprintf("%.1f %s", n, units[len(units)-1])
}

func wordwrap(s string, width int) string {
	var out []string
	for _, para := range strings.Split(s, "\n") {
		words := strings.Fields(para)
		if len(words) == 0 {
			out = append(out, "")
			continue
		}
		line := words[0]
		for _, w := range words[1:] {
			if len(line)+1+len(w) > width {
				out = append(out, line)
				line = w
				continue
			}
			line += " " + w
		}
		out = append(out, line)
	}
	return strings.Join(out, "\n")
}

// sortAny orders a mixed sequence the way Jinja's sort does: numbers
// numerically, strings lexically, everything else by rendered form.
func sortAny(items []any, reverse, caseSensitive bool, key func(any) any) {
	// A nil key means the item itself. Without this the zero value of
	// the parameter is a nil func that is called on every comparison,
	// and a panic inside a render is a node crash rather than an error
	// an operator can read.
	if key == nil {
		key = func(v any) any { return v }
	}
	sort.SliceStable(items, func(i, j int) bool {
		a, b := key(items[i]), key(items[j])
		less := lessValue(a, b, caseSensitive)
		if reverse {
			return lessValue(b, a, caseSensitive)
		}
		return less
	})
}

func lessValue(a, b any, caseSensitive bool) bool {
	as, aIsStr := a.(string)
	bs, bIsStr := b.(string)
	if aIsStr && bIsStr {
		if !caseSensitive {
			return strings.ToLower(as) < strings.ToLower(bs)
		}
		return as < bs
	}
	af, aok := asFloat(a)
	bf, bok := asFloat(b)
	if aok && bok {
		return af < bf
	}
	return renderValue(a) < renderValue(b)
}

// pyRoundInt is Python's round() of an integer: unchanged at a precision
// of zero or more, and to the nearest 10**-precision, half to even,
// below. A bool is an int to Python. ok is false for anything else.
func pyRoundInt(v any, precision int64) (int64, bool) {
	var n int64
	switch t := v.(type) {
	case int64:
		n = t
	case int:
		n = int64(t)
	case bool:
		if t {
			n = 1
		}
	default:
		return 0, false
	}
	if precision >= 0 {
		return n, true
	}
	if precision < -18 {
		return 0, true
	}
	d := new(big.Int).Exp(big.NewInt(10), big.NewInt(-precision), nil)
	q := roundHalfEven(new(big.Rat).SetFrac(big.NewInt(n), d))
	return new(big.Int).Mul(q, d).Int64(), true
}

// pyRoundFloat is Python's round() of a float: half to even, on the
// float's exact value. strconv's 'f' formatting rounds that way; a
// negative precision, which 'f' cannot take, is done in exact rationals.
// Measured against Python 3's round on sixteen cases chosen for ties and
// for decimals a float cannot hold (2.675, 1.005, 0.125, -0.5, 5e-324),
// and on 3,000 random values at precisions -5 to 6, signed zeros
// included: none differed.
func pyRoundFloat(x float64, precision int64) float64 {
	if math.IsInf(x, 0) || math.IsNaN(x) {
		return x
	}
	if precision >= 0 {
		if precision > 340 {
			return x
		}
		r, _ := strconv.ParseFloat(strconv.FormatFloat(x, 'f', int(precision), 64), 64)
		return r
	}
	if precision < -340 {
		return math.Copysign(0, x)
	}
	d := new(big.Int).Exp(big.NewInt(10), big.NewInt(-precision), nil)
	exact := new(big.Rat).SetFloat64(x)
	q := roundHalfEven(new(big.Rat).Quo(exact, new(big.Rat).SetInt(d)))
	r, _ := new(big.Rat).SetInt(new(big.Int).Mul(q, d)).Float64()
	return math.Copysign(r, x)
}

// roundHalfEven rounds r to the nearest integer, a tie to the even one.
func roundHalfEven(r *big.Rat) *big.Int {
	num, den := r.Num(), r.Denom()
	q, m := new(big.Int).QuoRem(num, den, new(big.Int))
	// QuoRem truncates toward zero; compare twice the remainder with the
	// denominator to see which side of the half it falls.
	twice := new(big.Int).Mul(new(big.Int).Abs(m), big.NewInt(2))
	switch twice.Cmp(den) {
	case 1:
		q.Add(q, big.NewInt(int64(num.Sign())))
	case 0:
		if q.Bit(0) == 1 {
			q.Add(q, big.NewInt(int64(num.Sign())))
		}
	}
	return q
}
