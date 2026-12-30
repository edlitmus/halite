// Package cli holds what the three binaries share: argument parsing in
// Salt's conventions, output formatting, and the local execution context.
package cli

import (
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"unicode"
	"unicode/utf8"

	"github.com/halostat/halostat/internal/value"
	"github.com/halostat/halostat/internal/yaml"
)

// Args is a parsed command line: the flags, the positional arguments, and
// the key=value pairs.
//
// Salt's habit of YAML-parsing every command line argument is not
// reproduced. It is the cause of a long tail of surprises, such as a
// package version 1.0 becoming a float and NO becoming a boolean:
// arguments are strings unless a type is declared, and each module
// function declares its parameter types. SPEC section 9.2.
type Args struct {
	// Flags are the --name and --name=value options.
	Flags map[string]string
	// Positional are the bare arguments, in order.
	Positional []string
	// Kwargs are the key=value arguments.
	Kwargs *value.Map
}

// Flag reads a flag with a default.
func (a *Args) Flag(name, def string) string {
	if v, ok := a.Flags[name]; ok {
		if v == "" {
			return "true"
		}
		return v
	}
	return def
}

// Has reports whether a flag was given.
func (a *Args) Has(name string) bool { _, ok := a.Flags[name]; return ok }

// Bool reads a boolean flag. A bare `--name` is true.
// Help reports whether the command line asks what the program is rather than
// for it to run: `--help`, or `-h`. The parser reads `-h` as a flag called
// `h`, so a program that looked only for `help` ran `enroll -h` as a real
// enrol (issue 882). Presence is what counts: `-h` takes the next word as its
// value, and `halostat-node enroll -h now` is still a request for help.
func (a *Args) Help() bool {
	if a.Bool("help", false) {
		return true
	}
	_, short := a.Flags["h"]
	return short
}

func (a *Args) Bool(name string, def bool) bool {
	v, ok := a.Flags[name]
	if !ok {
		return def
	}
	switch strings.ToLower(v) {
	case "", "true", "yes", "1", "on":
		return true
	case "false", "no", "0", "off":
		return false
	}
	return def
}

// BoolFlags are the long flags that never take a value, so that
// `--test apply` reads as the flag plus a positional rather than
// swallowing the subcommand.
//
// Everything else is assumed to take a value when the next token is not
// itself a flag, which is what makes both `--out json` and `--out=json`
// work the way an operator expects.
var BoolFlags = map[string]bool{
	"local": true, "test": true, "permissive": true, "help": true,
	"version": true, "diff": true, "progress": true, "force": true,
	"async": true, "verbose": true, "require-match": true, "fresh": true,
	"clean": true, "no-color": true, "failhard": true,
	// `keys reset-renewals --dry-run web1` would take the node as its value.
	"dry-run": true,
	// `lint --rendered bad.sls` read the file as the flag's value and
	// then said lint needed a path; `pillar --reveal get key` would take
	// `get` the same way. DIVERGENCE 5.261.
	"rendered": true, "reveal": true,
	// `run --parallel '*' test.ping` would take the target as its value.
	"parallel": true,
}

// Parse splits an argument vector.
func Parse(argv []string) (*Args, error) {
	a := &Args{Flags: map[string]string{}, Kwargs: value.NewMap(4)}
	positionalOnly := false

	for i := 0; i < len(argv); i++ {
		arg := argv[i]
		switch {
		case arg == "--":
			// -- ends option parsing, not argument parsing: a key=value
			// pair after it is still a kwarg, because it is an argument
			// rather than an option. A literal that must not be read as a
			// kwarg is one whose key is not an identifier, which is
			// already the rule looksLikeKwarg applies.
			positionalOnly = true

		case !positionalOnly && strings.HasPrefix(arg, "--"):
			name, val, hasVal := strings.Cut(arg[2:], "=")
			if hasVal {
				a.Flags[name] = val
				continue
			}
			if !BoolFlags[name] && i+1 < len(argv) && !strings.HasPrefix(argv[i+1], "-") {
				a.Flags[name] = argv[i+1]
				i++
				continue
			}
			a.Flags[name] = ""

		case !positionalOnly && strings.HasPrefix(arg, "-") && len(arg) > 1:
			// A single-letter target flag takes the next argument, which
			// is how `-G os_family:Debian` is written.
			name := arg[1:]
			if i+1 < len(argv) && !strings.HasPrefix(argv[i+1], "-") {
				a.Flags[name] = argv[i+1]
				i++
				continue
			}
			a.Flags[name] = ""

		case looksLikeKwarg(arg):
			key, val, _ := strings.Cut(arg, "=")
			parsed, err := ParseKwargValue(val)
			if err != nil {
				return nil, fmt.Errorf("argument %s: %w", key, err)
			}
			a.Kwargs.Set(key, parsed)

		default:
			a.Positional = append(a.Positional, arg)
		}
	}
	return a, nil
}

// looksLikeKwarg reports whether an argument is a key=value pair rather
// than a positional argument that happens to contain an equals sign.
func looksLikeKwarg(arg string) bool {
	key, _, ok := strings.Cut(arg, "=")
	if !ok || key == "" {
		return false
	}
	for i, r := range key {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r == '_':
		case r >= '0' && r <= '9' && i > 0:
		default:
			return false
		}
	}
	return true
}

// ParseKwargValue reads a command line value.
//
// A bare value is a string. JSON is recognised only when it is written as
// JSON, which is how a structured argument is passed unambiguously:
// `pkgs='["a","b"]'`. That is the whole departure from Salt here, and it
// is what stops a version 1.0 from becoming a float.
//
// Exported so that `halostat-hub policy test --kwarg` reads a value as `run`
// does. It kept every value a string, so a rule requiring `test: true`
// (compared by type) allowed the call `run` sent and denied the one it was
// asked about (issue 881). One parser with two callers cannot drift; two
// copies of its rules could, and did.
func ParseKwargValue(s string) (any, error) {
	trimmed := strings.TrimSpace(s)
	if len(trimmed) >= 2 {
		switch trimmed[0] {
		case '[', '{':
			v, err := value.DecodeJSON([]byte(trimmed))
			if err != nil {
				return nil, fmt.Errorf("looks like JSON but did not parse: %w", err)
			}
			return v, nil
		}
	}
	// The explicit booleans and null are recognised, because a flag
	// argument such as `test=True` has no other sensible reading.
	switch trimmed {
	case "True", "true":
		return true, nil
	case "False", "false":
		return false, nil
	case "None", "null":
		return nil, nil
	}
	return s, nil
}

// ---- output ----

// Format names an output rendering.
type Format string

const (
	// Nested is Salt's default rendering.
	Nested Format = "nested"
	// JSON is the frozen, versioned schema downstream tooling depends on.
	JSON Format = "json"
	// YAML renders through halostat's own encoder.
	YAML Format = "yaml"
	// Quiet prints nothing.
	Quiet Format = "quiet"
	// Txt prints one line per top-level key.
	Txt Format = "txt"
)

// ParseFormat reads an --out value.
func ParseFormat(s string) (Format, error) {
	switch Format(s) {
	case Nested, JSON, YAML, Quiet, Txt:
		return Format(s), nil
	case "":
		return Nested, nil
	}
	return "", fmt.Errorf("unknown output format %q; halostat offers nested, json, yaml, txt, and quiet", s)
}

// ParseOut reads an `--out` value for a command that prints a report it
// formats itself when the operator asks for nothing.
//
// own is that command's word for that report -- `doctor`'s "summary",
// `orch`'s "timeline". Those are deliberately **not** Formats. A Format
// names a rendering of a value tree and Write has a branch for each one;
// a report the command writes by hand has none, so admitting one to the
// Format vocabulary would mean Write silently rendering nested instead.
//
// Passing such a word to ParseFormat is what made `halostat-hub doctor`
// unrunnable: it defaulted `--out` to "summary", ParseFormat rejected
// the default nothing had chosen, and the command exited before it
// checked anything. DIVERGENCE 5.158.
//
// The two answers come back together on purpose. The sites that
// hand-rolled this compared the string themselves and returned before
// consulting the error, so a wrong `--out` was accepted and ignored the
// moment the default changed. Here the error cannot be skipped.
func ParseOut(own, s string) (ownReport bool, f Format, err error) {
	if s == "" || s == own {
		return true, Nested, nil
	}
	f, err = ParseFormat(s)
	return false, f, err
}

// Write renders a value in the chosen format.
func Write(w io.Writer, v any, f Format, indent int) error {
	switch f {
	case Quiet:
		return nil
	case JSON:
		b, err := value.EncodeJSON(v, indent)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(w, string(b))
		return err
	case YAML:
		_, err := fmt.Fprint(w, yaml.Encode(v, yaml.EncodeOptions{}))
		return err
	case Txt:
		return writeTxt(w, v)
	default:
		return writeNested(w, v, 0)
	}
}

func writeTxt(w io.Writer, v any) error {
	m, ok := v.(*value.Map)
	if !ok {
		_, err := fmt.Fprintln(w, renderScalar(v))
		return err
	}
	for _, e := range m.Entries() {
		if _, err := fmt.Fprintf(w, "%s: %s\n", Visible(value.KeyString(e.Key)), txtValue(e.Val)); err != nil {
			return err
		}
	}
	return nil
}

// txtValue renders what one line of --out=txt holds.
//
// A scalar prints as it does everywhere. A mapping or a list does not
// have a one-line form of its own, and it used to fall through to
// renderScalar, which formats an unknown type with %v: a state run's
// return printed as `&{[{__id__ ...} {__sls__ ...}] map[s__id__:0 ...]}`,
// the Go struct behind the value, with a pointer in it. Compact JSON is
// the form that is one line, round-trips, and that a person can read.
func txtValue(v any) string {
	switch v.(type) {
	case *value.Map, []any:
		b, err := value.EncodeJSON(v, 0)
		if err == nil {
			return string(b)
		}
	}
	return renderScalar(v)
}

// writeNested renders the tree the way `--out=nested` does.
func writeNested(w io.Writer, v any, depth int) error {
	pad := strings.Repeat("    ", depth)
	switch t := v.(type) {
	case *value.Map:
		for _, e := range t.Entries() {
			key := Visible(value.KeyString(e.Key))
			switch sub := e.Val.(type) {
			case *value.Map:
				if sub.Len() == 0 {
					fmt.Fprintf(w, "%s%s: {}\n", pad, key)
					continue
				}
				fmt.Fprintf(w, "%s%s:\n", pad, key)
				if err := writeNested(w, sub, depth+1); err != nil {
					return err
				}
			case []any:
				if len(sub) == 0 {
					fmt.Fprintf(w, "%s%s: []\n", pad, key)
					continue
				}
				fmt.Fprintf(w, "%s%s:\n", pad, key)
				if err := writeNested(w, sub, depth+1); err != nil {
					return err
				}
			default:
				fmt.Fprintf(w, "%s%s: %s\n", pad, key, renderScalar(e.Val))
			}
		}
	case []any:
		for _, item := range t {
			switch sub := item.(type) {
			case *value.Map, []any:
				fmt.Fprintf(w, "%s-\n", pad)
				if err := writeNested(w, sub, depth+1); err != nil {
					return err
				}
			default:
				fmt.Fprintf(w, "%s- %s\n", pad, renderScalar(item))
			}
		}
	default:
		fmt.Fprintf(w, "%s%s\n", pad, renderScalar(v))
	}
	return nil
}

func renderScalar(v any) string {
	switch t := v.(type) {
	case nil:
		return "None"
	case bool:
		if t {
			return "True"
		}
		return "False"
	case string:
		t = Visible(t)
		if strings.Contains(t, "\n") {
			return "|\n        " + strings.ReplaceAll(strings.TrimRight(t, "\n"), "\n", "\n        ")
		}
		return t
	}
	return Visible(value.KeyString(v))
}

// Visible spells out every control character but a newline and a tab, as
// Go quotes one: an escape is printed as \x1b rather than sent.
//
// What these formats print is mostly what nodes returned, and a node
// chooses its strings and its map keys. Sent to the terminal as they
// were, a compromised node's cursor movements and carriage returns could
// overwrite the rows printed for other nodes -- a failure made to look
// like a success -- and an OSC sequence could set the window title or,
// where the terminal allows it, the clipboard, with a command for the
// operator to paste (finding 106 of the 2026-12-10 audit, DIVERGENCE
// 5.962). Always, not only on a terminal: output piped to `less -R` or
// a log that is later cat'd reaches one anyway.
func Visible(s string) string {
	if !strings.ContainsFunc(s, needsEscape) {
		return s
	}
	var b strings.Builder
	for _, r := range s {
		if !needsEscape(r) {
			b.WriteRune(r)
			continue
		}
		quoted := strconv.QuoteRune(r)
		b.WriteString(quoted[1 : len(quoted)-1])
	}
	return b.String()
}

// VisibleValue is v with Visible applied to every string in it, keys
// included, for a printer that formats a tree itself rather than through
// Write.
func VisibleValue(v any) any {
	switch t := v.(type) {
	case string:
		return Visible(t)
	case []any:
		out := make([]any, len(t))
		for i, item := range t {
			out[i] = VisibleValue(item)
		}
		return out
	case *value.Map:
		out := value.NewMap(t.Len())
		for _, e := range t.Entries() {
			out.Set(VisibleValue(e.Key), VisibleValue(e.Val))
		}
		return out
	}
	return v
}

func needsEscape(r rune) bool {
	return r != '\n' && r != '\t' && (unicode.IsControl(r) || r == utf8.RuneError)
}

// Redact scrubs secrets out of a fatal message. SPEC 26.1 puts the
// redactor at the sink, and for an error message this is the sink: a
// decrypted pillar value reaches here through whichever error happens to
// quote it, and no caller can be relied on to remember.
//
// Nil scrubs nothing, which is what a program with no secrets wants.
var Redact func(string) string

// ExitUsage is the exit status for a command line that was not
// understood: no subcommand, or one that does not exist. It is
// sysexits(3)'s EX_USAGE, the convention on FreeBSD.
//
// Not 2, which is what a usage error conventionally exits and what
// halostat-node's did: a state run that changed nothing exits 2 (SPEC
// 11.4), so a cron line with a typo in its subcommand reported
// "converged" every night and nothing about it looked wrong. Not 1 either,
// which is a run with a failed state -- a typo is not a failed state, and
// an operator alerting on 1 should not be paged about one. DIVERGENCE
// 5.198.
const ExitUsage = 64

// Usagef prints an error about the command line and exits ExitUsage.
//
// Fatalf's twin for the one case it must not be used for: a command line
// that was not understood. Fatalf exits 1, which halostat-hub run and
// halostat-node use to mean a node or a state failed, so a typo there read
// as a failed deploy -- and a malformed number that went unread instead
// ran the deploy on the wrong nodes. DIVERGENCE 5.219.
func Usagef(format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	if Redact != nil {
		msg = Redact(msg)
	}
	fmt.Fprintln(os.Stderr, "halostat: "+msg)
	os.Exit(ExitUsage)
}

// IntFlag reads a whole-number flag: def when it is not given, and
// otherwise a number no smaller than min, or a usage error.
//
// Every numeric flag used to be read with fmt.Sscanf and its error
// dropped. That reads leading digits and stops, so `--limit 10x` was 10
// and `1.5` was 1; `abc` failed, leaving whatever the variable held; and
// a negative or zero value went through untouched. For `run --subset`
// and `--batch-safe-limit` that meant no limit at all. DIVERGENCE 5.219,
// 5.221.
func IntFlag(a *Args, name string, def, min int) int {
	raw, given := a.Flags[name]
	if !given || raw == "" {
		return def
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < min {
		Usagef("--%s %q is not a whole number of at least %d", name, raw, min)
	}
	return n
}

// ExitConfig is the exit status of a service that stopped at startup on
// a fault in its configuration or its key material: sysexits(3)'s
// EX_CONFIG, which systemd also knows by that name.
//
// It exists so that a service manager can tell "do not restart this"
// from "try again". `halostat-hub serve` exited 1 for both: for an
// `ext_pillar` source with no extension behind it, and for a listen
// address the host had not been given yet. The hub's unit restarted on
// 1, as it must for the second, so a hub with the first restarted every
// five seconds -- 427 times on one host before anybody looked, each one
// the same three lines in the journal. A unit cannot prevent restart on
// 1 without also preventing it on the second, so the two have to be
// different numbers. DIVERGENCE 5.287. `halostat-api serve` uses it the
// same way, for the opposite defect: its unit stopped on 1, so an API
// whose listen address came up late stayed down (5.289).
//
// Not 1, which halostat-hub run and halostat-node use to mean a node or a
// state failed, and not 64, which is a command line that was not
// understood.
const ExitConfig = 78

// fatalStatus is what Fatalf exits with: 1, or ExitConfig while a service
// is reading its configuration (ConfigFaults). Atomic because the
// service has goroutines running by the time it switches back.
var fatalStatus atomic.Int32

func init() { fatalStatus.Store(1) }

// ConfigFaults makes Fatalf exit ExitConfig, until the function it
// returns is called, which puts it back to 1.
//
// For a service's startup, where nearly every Fatalf is a setting that
// will not parse, a file of key material that will not load, or a
// directory the service may not write -- none of which a restart can
// change -- and they are spread through helpers that other subcommands
// share. Marking the phase rather than each call site keeps `keys` and
// `jobs` exiting 1 as documented, and means a check added to startup
// later is classified without anyone remembering to. The cost is the
// other way round: a startup failure a restart could fix has to say so,
// with Exitf, or it stops the unit.
func ConfigFaults() (done func()) {
	fatalStatus.Store(ExitConfig)
	return func() { fatalStatus.Store(1) }
}

// Fatalf prints an error and exits non-zero: 1, or ExitConfig inside
// ConfigFaults. The message goes to stderr so that a caller piping the
// output gets only the data.
func Fatalf(format string, args ...any) {
	Exitf(int(fatalStatus.Load()), format, args...)
}

// Exitf is Fatalf with the status chosen by the caller, for the failure
// that has to be told apart from those around it.
func Exitf(status int, format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	if Redact != nil {
		msg = Redact(msg)
	}
	fmt.Fprintln(os.Stderr, "halostat: "+msg)
	os.Exit(status)
}
