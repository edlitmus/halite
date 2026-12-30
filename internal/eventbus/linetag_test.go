package eventbus

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

// lineTag and the decoder must agree: Read skips a record on lineTag's
// word without decoding it (DIVERGENCE 5.808.21), so a tag it read wrong
// would lose a record a subscriber asked for. Where it cannot be sure it
// has to say so, and leave the record to the decoder.
func TestLineTagAgreesWithTheDecoder(t *testing.T) {
	cases := []struct {
		tag  string
		fast bool // whether the fast path should be taken at all
	}{
		{"halostat/job/20261216T000000/ret/node-1", true},
		{"halostat/node/日本/start", true},
		{strings.Repeat("a/", 255) + "b", true},
		{`halostat/odd/"quoted"`, false},
		{`halostat/odd/back\slash`, false},
		{"halostat/odd/<html>&", false},
		// Written as U+FFFD, raw, and read back as the same.
		{"halostat/odd/\xff", true},
		{`halostat/odd/end\`, false},
	}
	for _, c := range cases {
		e := &Event{Tag: c.tag, Stamp: time.Date(2026, 12, 16, 1, 2, 3, 4000, time.UTC), Node: "n",
			// A payload that carries its own _tag, which must not be
			// mistaken for the record's.
			Data: map[string]any{"_tag": "halostat/decoy", "x": 1}}
		line, err := e.encode()
		if err != nil {
			t.Fatal(err)
		}
		var back Event
		if err := back.UnmarshalJSON(line); err != nil {
			t.Fatal(err)
		}
		got, ok := lineTag(line)
		if ok != c.fast {
			t.Errorf("%q: lineTag ok=%v, want %v (line %s)", c.tag, ok, c.fast, line)
		}
		if ok && got != back.Tag {
			t.Errorf("%q: lineTag read %q, the decoder %q", c.tag, got, back.Tag)
		}
	}
	for _, line := range []string{
		`{"_stamp":"2026-12-16T01:02:03Z","_tag":"halostat/torn`,
		`{"_tag":"halostat/a","_stamp":"2026-12-16T01:02:03Z"}`,
		`{"_stamp":"2026-12-16T01:02:03Z", "_tag":"halostat/a"}`,
		`{"_stamp":"2026-12-16T01:02:03Z","_tag":"halostat/a"x}`,
		`not json at all`,
	} {
		if tag, ok := lineTag([]byte(line + "\n")); ok {
			t.Errorf("lineTag read %q from %s, a line not in encode's shape", tag, line)
		}
	}
}

// A filtered Read returns exactly what decoding every record and then
// filtering did: the same records, at the same offsets, continuing from
// the same place, a page at a time as well as all at once.
func TestAFilteredReadMatchesDecodingEverything(t *testing.T) {
	b := newBus(t)
	tags := []string{"halostat/job/*/ret/**", `halostat/odd/"q"/*`, "halostat/node/日本/*"}
	for i := 0; i < 60; i++ {
		var tag string
		switch i % 6 {
		case 0, 1:
			tag = fmt.Sprintf("halostat/job/%d/ret/n%d", i, i)
		case 2:
			tag = fmt.Sprintf(`halostat/odd/"q"/%d`, i) // escaped on disk: the decoder's path
		case 3:
			tag = "halostat/node/日本/start"
		default:
			tag = fmt.Sprintf("halostat/job/%d/new", i) // matches nothing
		}
		put(t, b, tag, map[string]any{"i": i, "_tag": "halostat/job/decoy/ret/x"})
		if i == 30 {
			// A torn record, as a crash leaves: skipped by both paths.
			b.mu.Lock()
			f, err := os.OpenFile(b.path(b.segment), os.O_APPEND|os.O_WRONLY, 0)
			if err != nil {
				b.mu.Unlock()
				t.Fatal(err)
			}
			n, err := f.WriteString(`{"_stamp":"2026-12-16T01:02:03Z","_tag":"halostat/job/1/ret/torn` + "\n")
			f.Close()
			b.written += int64(n)
			b.mu.Unlock()
			if err != nil {
				t.Fatal(err)
			}
		}
	}

	all, allNext, err := b.Read(Earliest, nil, 1000)
	if err != nil {
		t.Fatal(err)
	}
	var want []string
	for _, e := range all {
		if MatchAny(tags, e.Tag) {
			want = append(want, e.Tag+"@"+e.Offset)
		}
	}
	if len(want) != 40 {
		t.Fatalf("the reference read found %d matching records, want 40", len(want))
	}

	got, next, err := b.Read(Earliest, tags, 1000)
	if err != nil {
		t.Fatal(err)
	}
	if s := records(got); s != strings.Join(want, "\n") {
		t.Errorf("filtered read:\n%s\nwant:\n%s", s, strings.Join(want, "\n"))
	}
	if next != allNext {
		t.Errorf("a filtered read continues from %s, an unfiltered one from %s", next, allNext)
	}

	var paged []Event
	from := Earliest
	for i := 0; i < 100; i++ {
		page, n, err := b.Read(from, tags, 7)
		if err != nil {
			t.Fatal(err)
		}
		paged = append(paged, page...)
		if n == from {
			break
		}
		from = n
	}
	if s := records(paged); s != strings.Join(want, "\n") {
		t.Errorf("paged read:\n%s\nwant:\n%s", s, strings.Join(want, "\n"))
	}
}

func records(events []Event) string {
	var out []string
	for _, e := range events {
		out = append(out, e.Tag+"@"+e.Offset)
	}
	return strings.Join(out, "\n")
}
