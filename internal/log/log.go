// Package log is the structured logging of SPEC section 26.1.
//
// One object per line to stderr, to a file, or to both, with the fields
// that section names. A console format exists for interactive use, where
// a JSON object per diagnostic is worse than useless.
//
// The value-based redactor of 26.1 is applied here, at the sink, so a
// value cannot escape through a path that forgot about it. What is not
// here is per-component levels and the journal sink.
package log

import (
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/halostat/halostat/internal/fileperm"
	"github.com/halostat/halostat/internal/redact"
)

// Level is a severity. Ordered so that a threshold is a comparison.
type Level int

const (
	Error Level = iota
	Warn
	Info
	Debug
	Trace
)

var levelNames = map[Level]string{
	Error: "error", Warn: "warn", Info: "info", Debug: "debug", Trace: "trace",
}

func (l Level) String() string {
	if s, ok := levelNames[l]; ok {
		return s
	}
	return "info"
}

// ParseLevel reads a level name, including the three Salt spells that
// have no halostat equivalent. SPEC 26.1 asks that they be mapped on input
// rather than refused, because an operator translating a configuration
// should not have to look them up.
func ParseLevel(s string) (Level, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "error", "critical", "fatal":
		return Error, true
	case "warn", "warning":
		return Warn, true
	case "info", "":
		return Info, true
	case "debug":
		return Debug, true
	case "trace", "garbage":
		return Trace, true
	case "quiet":
		// Salt's `quiet` silences everything short of a failure.
		return Error, true
	case "profile":
		// Salt's `profile` sits between info and debug; there is no such
		// level here, and info is the honest neighbour.
		return Info, true
	}
	return Info, false
}

// Format selects the rendering.
type Format int

const (
	// JSON is one object per line, which is the default because a node
	// runs unattended far more often than it is watched.
	JSON Format = iota
	// Console is for a person reading it now.
	Console
)

func ParseFormat(s string) (Format, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "json", "":
		return JSON, true
	case "console", "text":
		return Console, true
	}
	return JSON, false
}

// Logger writes records at or below its level.
type Logger struct {
	// out is the writer, and is shared by every logger With derives
	// from this one, together with what serialises it.
	//
	// It was a writer and a mutex per Logger, so a child from With
	// locked its own while writing to its parent's writer, and the two
	// wrote at once (issue 614, DIVERGENCE 5.616). Over a MultiWriter of
	// stderr and a file, two records could reach the two sinks in
	// different orders; over a writer that is not safe for concurrent
	// use, a buffer or a pipe wrapper, they could interleave inside a
	// line or race. What has to be held is the writer, and there is one
	// writer, so there is one lineWriter, which also batches the lines
	// that queue for it (5.808.19).
	out   *lineWriter
	level Level
	form  Format
	// fields are attached to every record: the node identity and the
	// component, per SPEC 26.1.
	fields map[string]any
	// now is the clock, so a test can pin the timestamp.
	now func() time.Time
	// secrets scrubs known values out of every record. SPEC 26.1 puts
	// the redactor at the sink for the reason that matters: a log line
	// added later cannot forget to call it.
	secrets *redact.Set
	// closers are the sinks this logger opened and must close.
	closers []io.Closer
}

// Options configure a logger.
type Options struct {
	Level  Level
	Format Format
	// File, when set, receives the records as well as stderr.
	File string
	// FileLevel is the level for the file sink, defaulting to Level.
	FileLevel *Level
	// Fields are attached to every record.
	Fields map[string]any
	// Stderr is where the console sink writes. Nil means os.Stderr.
	Stderr io.Writer
	// Secrets are scrubbed from every record. Nil scrubs nothing.
	Secrets *redact.Set
}

// New builds a logger. A file that cannot be opened is an error rather
// than a silent fall back to stderr: an operator who asked for a file is
// relying on it being there.
func New(opts Options) (*Logger, error) {
	stderr := opts.Stderr
	if stderr == nil {
		stderr = os.Stderr
	}
	l := &Logger{out: &lineWriter{out: stderr}, level: opts.Level, form: opts.Format, fields: opts.Fields,
		now: time.Now, secrets: opts.Secrets}
	if l.fields == nil {
		l.fields = map[string]any{}
	}
	if opts.File != "" {
		f, err := fileperm.OpenFile(opts.File, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return nil, fmt.Errorf("opening the log file: %w", err)
		}
		l.closers = append(l.closers, f)
		l.out = &lineWriter{out: io.MultiWriter(stderr, f)}
	}
	return l, nil
}

// Close releases any file the logger opened.
func (l *Logger) Close() error {
	var err error
	for _, c := range l.closers {
		if cerr := c.Close(); cerr != nil && err == nil {
			err = cerr
		}
	}
	return err
}

// Enabled reports whether a level would be written, so a caller can skip
// building a message nobody will see.
func (l *Logger) Enabled(level Level) bool { return level <= l.level }

// With returns a logger that attaches one more field to every record.
func (l *Logger) With(key string, value any) *Logger {
	fields := make(map[string]any, len(l.fields)+1)
	for k, v := range l.fields {
		fields[k] = v
	}
	fields[key] = value
	return &Logger{out: l.out, level: l.level, form: l.form, fields: fields, now: l.now, secrets: l.secrets}
}

// Log writes one record.
func (l *Logger) Log(level Level, msg string, kv ...any) {
	if !l.Enabled(level) {
		return
	}
	rec := make(map[string]any, len(l.fields)+len(kv)/2+3)
	for k, v := range l.fields {
		rec[k] = v
	}
	for i := 0; i+1 < len(kv); i += 2 {
		key, ok := kv[i].(string)
		if !ok {
			continue
		}
		rec[key] = kv[i+1]
	}
	// Every field, not only the message: a secret arrives in whichever
	// one the caller happened to put it in.
	//
	// An error is made its text first. The redactor walks strings and
	// containers and returns anything else as it was, so an error field
	// went out unscrubbed: the console form printed it through %v with
	// any secret in it, and the JSON form wrote `{}`, because an error's
	// fields are unexported (DIVERGENCE 5.408). Not every fmt.Stringer
	// the same way: a time.Duration or time.Time field is written as
	// JSON in its own form, and turning it into its String() would
	// change what every such record says (5.462). fmt.Sprint rather than
	// Error(), because fmt recovers from a typed nil whose Error method
	// dereferences it, and a log line should not be what panics.
	//
	// A fmt.Stringer is scrubbed by its text, and replaced by the
	// scrubbed text only when that removed something. A Stringer with a
	// secret in it went to the console through %v in clear; one without
	// keeps its own form, so a duration stays a number in JSON. A
	// *url.URL is written as Redacted(), its password replaced, whether
	// or not the password is a registered secret: a URL's userinfo is a
	// credential by definition, and String() prints it.
	for k, v := range rec {
		switch t := v.(type) {
		case error:
			v = fmt.Sprint(t)
		case *url.URL:
			v = t.Redacted()
		case fmt.Stringer:
			text := fmt.Sprint(t)
			if scrubbed := l.secrets.Scrub(text); scrubbed != text {
				v = scrubbed
			}
		}
		rec[k] = l.secrets.ScrubValue(v)
	}
	rec["ts"] = l.now().UTC().Format("2006-01-02T15:04:05.000000Z07:00")
	rec["level"] = level.String()
	rec["msg"] = l.secrets.Scrub(msg)

	// The line is made before the lock is taken, and the lock covers only
	// the write. It covered the marshalling too, so every caller waited out
	// every other caller's encoding as well as its write. On r720 a relay
	// whose returns each logged a warning had 551,769 goroutines waiting on
	// this lock, its own session among them, and the one holding it was
	// inside json.Marshal, allocating in a heap that size: the relay wrote
	// nothing for three minutes (DIVERGENCE 5.808.10). The lock is still
	// needed, for the write: the parent and its With children share the
	// writer, and two writes at once interleave (issue 614). It is taken
	// in out.writeLine, which writes the lines that queue for it together
	// (5.808.19).
	var line string
	if l.form == Console {
		line = consoleLine(rec, l.fields)
	} else if encoded, err := json.Marshal(rec); err == nil {
		line = string(encoded)
	} else {
		// A record that will not marshal still has to reach the
		// operator; losing it silently is the failure this whole
		// package is here to avoid.
		line = consoleLine(rec, l.fields)
	}
	l.out.writeLine(line)
}

func (l *Logger) Error(msg string, kv ...any) { l.Log(Error, msg, kv...) }
func (l *Logger) Warn(msg string, kv ...any)  { l.Log(Warn, msg, kv...) }
func (l *Logger) Info(msg string, kv ...any)  { l.Log(Info, msg, kv...) }
func (l *Logger) Debug(msg string, kv ...any) { l.Log(Debug, msg, kv...) }

// consoleLine renders a record for a person: the message first, because
// that is what they are reading for, and the rest after it.
//
// A field the logger carries on every line is left out, because it is
// the same on every line: a node's own `node_id` and `component` are
// context, not news. A field of the same name that came from the call
// site is kept -- on the hub, `node_id` is which node, and eliding it
// there made every enrollment line say that something happened to
// somebody.
func consoleLine(rec map[string]any, fixed map[string]any) string {
	var b strings.Builder
	// The message's first line leads, and any further lines follow the
	// record line indented, as a multi-line field does below. Printed
	// whole, a message with a newline in it -- an error from a command
	// that wrote two lines, a pillar renderer's traceback -- started
	// its second line at column one, where it read as a record of its
	// own, and could be made to look like one with a level of its
	// choosing (issue 614, DIVERGENCE 5.616). The JSON form needs
	// nothing: there it is one escaped string.
	msg := fmt.Sprint(rec["msg"])
	head, rest, multi := strings.Cut(strings.TrimRight(msg, "\n"), "\n")
	fmt.Fprintf(&b, "%s: %s", rec["level"], head)
	keys := make([]string, 0, len(rec))
	for k := range rec {
		switch k {
		case "ts", "level", "msg":
			continue
		}
		if v, ok := fixed[k]; ok && fmt.Sprint(v) == fmt.Sprint(rec[k]) {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	// A value of several lines -- a file's rendered output at debug
	// level -- goes after the line as an indented block, rather than
	// inline, where its first line would sit after `rendered=` and the
	// rest would start at column one, indistinguishable from the next
	// record. DIVERGENCE 5.261. The JSON format is unchanged: there it is
	// one escaped string, and one record is still one line.
	var blocks []string
	for _, k := range keys {
		if text, ok := rec[k].(string); ok && strings.Contains(text, "\n") {
			blocks = append(blocks, k)
			continue
		}
		fmt.Fprintf(&b, " %s=%v", k, rec[k])
	}
	if multi {
		for _, line := range strings.Split(rest, "\n") {
			b.WriteString("\n    " + line)
		}
	}
	for _, k := range blocks {
		fmt.Fprintf(&b, "\n  %s:", k)
		for _, line := range strings.Split(strings.TrimRight(rec[k].(string), "\n"), "\n") {
			b.WriteString("\n    " + line)
		}
	}
	return b.String()
}
