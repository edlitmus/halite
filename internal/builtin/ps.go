package builtin

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"

	"github.com/halostat/halostat/internal/exec"
	"github.com/halostat/halostat/internal/regexcompat"
	"github.com/halostat/halostat/internal/signature"
	"github.com/halostat/halostat/internal/states"
	"github.com/halostat/halostat/internal/value"
)

// registerPS installs the `ps` module of SPEC 15.2.
//
// # Why this shells out
//
// The ledger recorded this module as not implemented with the reason
// "process enumeration is per-platform; FreeBSD needs `kvm` or `sysctl
// kern.proc`". Both of those are true and neither is reachable:
// `libkvm` is C, and `sysctl kern.proc` from Go needs either cgo or
// golang.org/x/sys, which SPEC 4.2 rules out. Linux's /proc could be
// read directly and no other platform has one, so a reader written that
// way would be a Linux module wearing a portable name.
//
// So it asks `ps`, which every unix has and which is specified: the
// column names used here are POSIX, and the two families that matter
// spell the same set the same way.
//
// # The machine-readable interface where there is one
//
// FreeBSD's `ps` speaks libxo, so on FreeBSD this asks for JSON and
// parses that. It is the `jls` decision of DIVERGENCE 5.32 for the same
// reason: parsing a human-aligned table where a structured interface
// exists is choosing the surface that bit `pf` in 5.31. Elsewhere the
// columns are requested explicitly and the command is taken as
// everything after the last fixed field, because a command line holds
// spaces and nothing else on the row does.
//
// # What it does not do
//
// No Windows. `ps` is a unix program and a Windows process list is a
// different mechanism entirely, which `win_task` and `win_service`
// already reach for what they need; a `ps` that quietly meant something
// else on one platform would be worse than one that says it does not
// run there.
//
// No CPU or memory totals. `status.loadavg`, `status.meminfo` and
// `status.uptime` already answer those, and a second spelling of the
// same number is a thing to keep in agreement for no gain.
func registerPS(r *Registries) {
	r.Exec.Add(
		exec.Module{
			Sig: signature.Signature{
				Module: "ps", Function: "pid_list",
				Doc:       "Every process ID on the node, in numeric order.",
				Returns:   "a list of process IDs",
				TestMode:  signature.TestNotApplicable,
				Platforms: unixOnly,
				Section:   "15.2",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) {
				procs, err := psList(c)
				if err != nil {
					return nil, err
				}
				out := make([]any, len(procs))
				for i, p := range procs {
					out[i] = p.PID
				}
				return out, nil
			},
		},
		exec.Module{
			Sig: signature.Signature{
				Module: "ps", Function: "proc_info",
				Doc: "What the node knows about one process. Refuses a process that is " +
					"not there, rather than answering with an empty mapping.",
				Params: []signature.Param{
					req("pid", signature.Int, "The process ID."),
				},
				Returns:   "a mapping of the process's fields",
				TestMode:  signature.TestNotApplicable,
				Platforms: unixOnly,
				Section:   "15.2",
			},
			Fn: psProcInfoFn,
		},
		exec.Module{
			Sig: signature.Signature{
				Module: "ps", Function: "pgrep",
				Doc: "The process IDs whose name matches a pattern. `full` matches the " +
					"whole command line rather than the program name, and `user` " +
					"restricts the search to one account.",
				Params: []signature.Param{
					req("pattern", signature.String, "A regular expression."),
					opt("full", signature.Bool, false, "Match the whole command line."),
					opt("user", signature.String, "", "Only this account's processes."),
				},
				Returns:   "a list of process IDs",
				TestMode:  signature.TestNotApplicable,
				Platforms: unixOnly,
				Section:   "15.2",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) {
				matched, err := psMatch(c, args)
				if err != nil {
					return nil, err
				}
				out := make([]any, len(matched))
				for i, p := range matched {
					out[i] = p.PID
				}
				return out, nil
			},
		},
		exec.Module{
			Sig: signature.Signature{
				Module: "ps", Function: "psaux",
				Doc: "The matching processes in full, which is what an operator wants " +
					"when `pgrep` has answered with a number they cannot place.",
				Params: []signature.Param{
					req("pattern", signature.String, "A regular expression."),
					opt("full", signature.Bool, true, "Match the whole command line."),
					opt("user", signature.String, "", "Only this account's processes."),
				},
				Returns:   "a list of mappings, one per matching process",
				TestMode:  signature.TestNotApplicable,
				Platforms: unixOnly,
				Section:   "15.2",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) {
				matched, err := psMatch(c, args)
				if err != nil {
					return nil, err
				}
				return psMaps(matched), nil
			},
		},
		exec.Module{
			Sig: signature.Signature{
				Module: "ps", Function: "top",
				Doc: "The heaviest processes, by processor share or by resident memory. " +
					"This is the incident question: what is eating the machine.",
				Params: []signature.Param{
					opt("num_processes", signature.Int, 5, "How many to return."),
					opt("by", signature.String, "cpu", "cpu or memory."),
				},
				Returns:   "a list of mappings, heaviest first",
				TestMode:  signature.TestNotApplicable,
				Platforms: unixOnly,
				Section:   "15.2",
			},
			Fn: psTopFn,
		},
		exec.Module{
			Sig: signature.Signature{
				Module: "ps", Function: "kill_pid",
				Doc: "Signal one process. The default is TERM, which asks; KILL, which " +
					"does not, has to be named.",
				Params: []signature.Param{
					req("pid", signature.Int, "The process ID."),
					opt("signal", signature.String, "TERM", "A signal name or number."),
					opt("force", signature.Bool, false, "Signal init, or this node's own process, which are refused otherwise."),
				},
				Returns:    "true when the signal was delivered",
				Mutates:    true,
				TestMode:   signature.TestReliable,
				Privileges: []string{"root to signal another account's process"},
				Platforms:  unixOnly,
				Section:    "15.2",
			},
			Fn: psKillPIDFn,
		},
		exec.Module{
			Sig: signature.Signature{
				Module: "ps", Function: "pkill",
				Doc: "Signal every process matching a pattern. Refuses a pattern that " +
					"matches nothing, so a tree cannot report success for a name it " +
					"has misspelled.",
				Params: []signature.Param{
					req("pattern", signature.String, "A regular expression."),
					opt("signal", signature.String, "TERM", "A signal name or number."),
					opt("full", signature.Bool, false, "Match the whole command line."),
					opt("user", signature.String, "", "Only this account's processes."),
					opt("force", signature.Bool, false, "Signal init, or this node's own process, which are refused otherwise."),
				},
				Returns:    "a mapping of the process IDs signalled",
				Mutates:    true,
				TestMode:   signature.TestReliable,
				Privileges: []string{"root to signal another account's process"},
				Platforms:  unixOnly,
				Section:    "15.2",
			},
			Fn: psPkillFn,
		},
	)
}

// psProcess is one row of the process table.
//
// The fields are the ones every unix `ps` reports under the same
// names. Anything platform-specific is deliberately absent: a mapping
// whose keys depend on the node is one a tree cannot be written
// against.
type psProcess struct {
	PID  int64
	PPID int64
	User string
	CPU  float64
	Mem  float64
	// PercentsKnown is false where this node's ps cannot report them.
	// BusyBox's refuses `%cpu` and `%mem` outright ("bad -o argument"),
	// so on Alpine they are absent rather than zero -- and zero is a
	// claim about an idle process, which is a different and wrong
	// answer.
	PercentsKnown bool
	RSS           int64
	VSZ           int64
	State         string
	Command       string
}

// Name is the program, without its path or its arguments, which is what
// `pgrep` matches unless it is asked for the whole line.
func (p psProcess) Name() string {
	field := p.Command
	if i := strings.IndexByte(field, ' '); i >= 0 {
		field = field[:i]
	}
	// A kernel thread is bracketed on Linux -- `[kworker/0:1]` -- and
	// the slash inside one is part of the name rather than a path.
	// Taking the last path element first turned that into `0:1`, so a
	// `pgrep kworker` matched nothing; the brackets come off and the
	// rest is left alone.
	if strings.HasPrefix(field, "[") && strings.HasSuffix(field, "]") {
		return strings.Trim(field, "[]")
	}
	// BusyBox writes `{comm} argv0 args...` when a process was executed
	// under a name other than its binary's -- a daemon started through a
	// symlink, say. The braced word is the executable, which is what
	// `pgrep` matches and what this should answer; without this the name
	// came back as the literal `{sleeper}`, braces and all.
	if strings.HasPrefix(field, "{") && strings.HasSuffix(field, "}") {
		return strings.Trim(field, "{}")
	}
	if i := strings.LastIndexByte(field, '/'); i >= 0 {
		field = field[i+1:]
	}
	return field
}

func (p psProcess) Map() *value.Map {
	m := value.NewMap(9)
	m.Set("pid", p.PID)
	m.Set("ppid", p.PPID)
	m.Set("user", p.User)
	m.Set("name", p.Name())
	if p.PercentsKnown {
		m.Set("cpu_percent", p.CPU)
		m.Set("mem_percent", p.Mem)
	} else {
		// nil, not 0: "this ps cannot say" is not "idle".
		m.Set("cpu_percent", nil)
		m.Set("mem_percent", nil)
	}
	m.Set("rss_kb", p.RSS)
	m.Set("vsz_kb", p.VSZ)
	m.Set("state", p.State)
	m.Set("command", p.Command)
	return m
}

func psMaps(procs []psProcess) []any {
	out := make([]any, len(procs))
	for i, p := range procs {
		out[i] = p.Map()
	}
	return out
}

// psColumns is the column set, in order. POSIX names, spelled the same
// by procps and by every BSD ps.
var psColumns = []string{"pid", "ppid", "user", "%cpu", "%mem", "rss", "vsz", "state", "command"}

// psList reads the process table.
func psList(c *exec.Context) ([]psProcess, error) {
	if psUsesLibxo() {
		return psListLibxo(c)
	}
	return psListColumns(c)
}

// psUsesLibxo reports whether this node's `ps` speaks libxo, which is a
// FreeBSD thing rather than a BSD thing: macOS and OpenBSD do not have
// it.
func psUsesLibxo() bool { return runtime.GOOS == "freebsd" }

// psListLibxo parses FreeBSD's own JSON.
//
// The field names are libxo's, which are not the column names: `%cpu`
// arrives as `percent-cpu` and `vsz` as `virtual-size`. They are read
// from the document rather than assumed positionally, which is the
// whole reason for preferring this interface.
func psListLibxo(c *exec.Context) ([]psProcess, error) {
	res, err := c.Run(exec.Command{Argv: []string{"ps", "--libxo=json", "-axwwo",
		strings.Join(psColumns, ",")}, IgnoreExitCode: true})
	if err != nil {
		return nil, err
	}
	if res.Code != 0 {
		return nil, fmt.Errorf("ps: %s", firstLine(res.Stderr))
	}
	decoded, err := value.DecodeJSON([]byte(res.Stdout))
	if err != nil {
		return nil, fmt.Errorf("ps --libxo=json returned something that is not JSON: %w", err)
	}
	top, ok := decoded.(*value.Map)
	if !ok {
		return nil, fmt.Errorf("ps --libxo=json returned a %T", decoded)
	}
	info, _ := top.Get("process-information")
	infoMap, ok := info.(*value.Map)
	if !ok {
		return nil, fmt.Errorf("ps --libxo=json has no process-information object")
	}
	rows, _ := infoMap.Get("process")
	list, ok := rows.([]any)
	if !ok {
		return nil, fmt.Errorf("ps --libxo=json has no process list")
	}

	out := make([]psProcess, 0, len(list))
	for _, row := range list {
		m, ok := row.(*value.Map)
		if !ok {
			continue
		}
		// Every value arrives as a string, including the numbers.
		out = append(out, psProcess{
			PID:     psInt(libxoField(m, "pid")),
			PPID:    psInt(libxoField(m, "ppid")),
			User:    libxoField(m, "user"),
			CPU:     psFloat(libxoField(m, "percent-cpu")),
			Mem:     psFloat(libxoField(m, "percent-memory")),
			RSS:     psInt(libxoField(m, "rss")),
			VSZ:     psInt(libxoField(m, "virtual-size")),
			State:   libxoField(m, "state"),
			Command: libxoField(m, "command"),
			// libxo reports both percentages, always.
			PercentsKnown: true,
		})
	}
	sortByPID(out)
	return out, nil
}

func libxoField(m *value.Map, key string) string {
	v, ok := m.Get(key)
	if !ok {
		return ""
	}
	return value.KeyString(v)
}

// psListColumns parses the column output every other unix gives.
//
// The command is everything after the eighth field, because it is the
// only column that holds spaces. `-ww` keeps it from being truncated at
// the terminal width, which is how a long Java command line becomes an
// unmatchable one.
func psListColumns(c *exec.Context) ([]psProcess, error) {
	layout := psArgv(c)
	res, err := c.Run(exec.Command{Argv: layout.Argv, IgnoreExitCode: true})
	if err != nil {
		return nil, err
	}
	if res.Code != 0 {
		return nil, fmt.Errorf("ps: %s", firstLine(res.Stderr))
	}
	return parsePSColumnsWith(layout, res.Stdout), nil
}

// parsePSColumns is the parsing, separated from the running so that the
// rule that matters can be tested without a process table: the command
// is everything after the eighth field, and it is the only column that
// can hold a space.
func parsePSColumns(stdout string) []psProcess {
	return parsePSColumnsWith(psLayout{Columns: psColumns, Header: true, Percents: true}, stdout)
}

// parsePSColumnsWith reads a listing against the columns that were
// actually asked for.
//
// The column set is no longer a constant: BusyBox's ps takes a different
// and shorter one (see psArgv), so the positions are looked up in the
// layout rather than written into the field accesses. The last column is
// always the command, and everything from it to the end of the line is
// rejoined on single spaces -- the original spacing inside a command
// line is not recoverable from a column listing and nothing reads it.
func parsePSColumnsWith(layout psLayout, stdout string) []psProcess {
	columns := layout.Columns
	if len(columns) == 0 {
		columns = psColumns
	}
	at := func(fields []string, name string) string {
		for i, c := range columns {
			if c == name {
				if i < len(fields) {
					return fields[i]
				}
				return ""
			}
		}
		return ""
	}

	var out []psProcess
	for i, line := range strings.Split(stdout, "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < len(columns) {
			continue
		}
		// A header is present on the BSD and BusyBox spellings and
		// absent on the Linux one, so it is recognised rather than
		// counted out.
		if i == 0 && strings.EqualFold(fields[0], "pid") {
			continue
		}
		p := psProcess{
			PID:           psInt(at(fields, "pid")),
			PPID:          psInt(at(fields, "ppid")),
			User:          at(fields, "user"),
			RSS:           psSize(at(fields, "rss")),
			VSZ:           psSize(at(fields, "vsz")),
			Command:       strings.Join(fields[len(columns)-1:], " "),
			PercentsKnown: layout.Percents,
		}
		// procps spells it `state` and BusyBox spells it `stat`.
		if s := at(fields, "state"); s != "" {
			p.State = s
		} else {
			p.State = at(fields, "stat")
		}
		if layout.Percents {
			p.CPU = psFloat(at(fields, "%cpu"))
			p.Mem = psFloat(at(fields, "%mem"))
		}
		out = append(out, p)
	}
	sortByPID(out)
	return out
}

// psLayout is one flavour of ps: what to run, which columns come back,
// and whether it prints a header.
type psLayout struct {
	Argv    []string
	Columns []string
	Header  bool
	// Percents is false for a ps that cannot report %cpu and %mem.
	Percents bool
}

// psBusyboxColumns is what BusyBox's ps will accept.
//
// Read off the real tool on Alpine 3.24 rather than guessed: `pid`,
// `ppid`, `user`, `comm`, `args`, `stat`, `rss` and `vsz` are taken, and
// `%cpu` and `%mem` are refused outright --
//
//	ps: bad -o argument '%cpu', supported arguments: ...
//
// It also spells two of them differently from procps: `stat` where the
// standard name is `state`, and `args` where it is `command`.
var psBusyboxColumns = []string{"pid", "ppid", "user", "rss", "vsz", "stat", "args"}

// psArgv is the command for a platform without libxo.
//
// # Three flavours, not two
//
// Linux's ps takes the standard syntax and BSD's takes its own, and the
// difference is not cosmetic: `ps -eo` on a BSD ps is a request for an
// event, and `ps -axo` on procps warns about the missing dash. Each gets
// the spelling its own manual documents.
//
// **BusyBox is a third, and it is not a dialect of either.** Alpine's ps
// is BusyBox's, whose entire usage is
//
//	ps [-o COL1,COL2=HEADER] [-T]
//
// -- no `-e`, no `-ww`, no `--no-headers`, no BSD `-ax`. The Linux
// spelling fails on it with `ps: unrecognized option: w`, which is how
// nine live tests failed on Alpine against a module that works
// everywhere else. It prints a header unconditionally and cannot report
// the two percentages at all, so those come back nil.
func psArgv(c *exec.Context) psLayout {
	if runtime.GOOS == "linux" {
		if psIsBusybox(c) {
			return psLayout{
				Argv:    []string{"ps", "-o", strings.Join(psBusyboxColumns, ",")},
				Columns: psBusyboxColumns,
				Header:  true,
			}
		}
		// `user:256`, because procps prints `user` eight wide and a longer
		// name as its first seven characters and a `+`: `systemd+` for
		// systemd-resolve, so the user filter never matched an account
		// with a longer name, and every process listing showed the
		// truncation (issue 321, section 5). The width suffix is procps's
		// alone; the column is still read as `user`.
		cols := make([]string, len(psColumns))
		for i, c := range psColumns {
			if c == "user" {
				c = "user:256"
			}
			cols[i] = c
		}
		return psLayout{
			Argv:     []string{"ps", "-eww", "--no-headers", "-o", strings.Join(cols, ",")},
			Columns:  psColumns,
			Percents: true,
		}
	}
	return psLayout{
		Argv:     []string{"ps", "-axwwo", strings.Join(psColumns, ",")},
		Columns:  psColumns,
		Header:   true,
		Percents: true,
	}
}

// psIsBusybox reports whether this node's ps is BusyBox's.
//
// Asked of the tool rather than inferred from the distribution: a Debian
// with busybox-static first on PATH is the same problem, and an Alpine
// with procps-compat installed is not. BusyBox answers `--help` with a
// banner naming itself and a non-zero status, so the output is what is
// read.
func psIsBusybox(c *exec.Context) bool {
	res, err := c.Run(exec.Command{Argv: []string{"ps", "--help"}, IgnoreExitCode: true})
	if err != nil {
		return false
	}
	return strings.Contains(res.Stdout+res.Stderr, "BusyBox")
}

func sortByPID(procs []psProcess) {
	sort.Slice(procs, func(i, j int) bool { return procs[i].PID < procs[j].PID })
}

func psInt(s string) int64 {
	n, _ := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	return n
}

// psSize reads a size column in KiB, including the abbreviations BusyBox
// writes when a number will not fit.
//
// # BusyBox shortens what it cannot fit, and `ParseInt` reads that as 0
//
// procps prints these columns as plain integers. BusyBox prints two
// significant figures and a unit when the value is wide -- a Go
// process's virtual size comes out as `1.1g` -- so the plain
// `strconv.ParseInt` this used returned **zero**, and a running process
// was reported as holding no memory at all. That is how
// `TestLivePSReadsTheRealProcessTable` failed on Alpine: the test binary
// is large enough for its own RSS to be abbreviated.
//
// # The abbreviation is lossy, and this cannot undo that
//
// Captured together on Alpine 3.24, for one process:
//
//	ps:    rss=3416      vsz=1.1g
//	/proc: VmRSS 3540 kB  VmSize 1226592 kB
//
// The suffix is 1024-based, so `1.1g` converts to 1153434 KiB against a
// true 1226592 -- about 6% out, and there is no way to recover the exact
// figure from this column. A caller that needs an exact number on such a
// node has to read /proc, which this does not do. An approximate size is
// still worth far more than a zero, and `ps.top by: memory` orders
// correctly on it.
func psSize(s string) int64 {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0
	}
	last := s[len(s)-1]
	var scale int64
	switch last {
	case 'k', 'K':
		scale = 1
	case 'm', 'M':
		scale = 1024
	case 'g', 'G':
		scale = 1024 * 1024
	case 't', 'T':
		scale = 1024 * 1024 * 1024
	default:
		// No suffix: a plain count of KiB, as procps always writes and
		// BusyBox writes when it fits.
		return psInt(s)
	}
	n, err := strconv.ParseFloat(strings.TrimSpace(s[:len(s)-1]), 64)
	if err != nil {
		return 0
	}
	return int64(n * float64(scale))
}

func psFloat(s string) float64 {
	f, _ := strconv.ParseFloat(strings.TrimSpace(s), 64)
	return f
}

// ---- the functions ----

func psProcInfoFn(c *exec.Context, args *value.Map) (any, error) {
	pid := states.Int(args, "pid", 0)
	procs, err := psList(c)
	if err != nil {
		return nil, err
	}
	for _, p := range procs {
		if p.PID == int64(pid) {
			return p.Map(), nil
		}
	}
	return nil, fmt.Errorf("no process %d is running", pid)
}

// psMatch is the shared selection behind pgrep, psaux and pkill.
func psMatch(c *exec.Context, args *value.Map) ([]psProcess, error) {
	pattern := states.Str(args, "pattern", "")
	if pattern == "" {
		return nil, fmt.Errorf("a pattern is needed; an empty one would match every process")
	}
	re, err := regexcompat.Compile(pattern)
	if err != nil {
		return nil, err
	}
	full := states.Bool(args, "full", false)
	user := states.Str(args, "user", "")

	procs, err := psList(c)
	if err != nil {
		return nil, err
	}
	var out []psProcess
	for _, p := range procs {
		if user != "" && p.User != user {
			continue
		}
		subject := p.Name()
		if full {
			subject = p.Command
		}
		if re.MatchString(subject) {
			out = append(out, p)
		}
	}
	return out, nil
}

func psTopFn(c *exec.Context, args *value.Map) (any, error) {
	count := states.Int(args, "num_processes", 5)
	if count <= 0 {
		return nil, fmt.Errorf("num_processes is %d; it has to be at least 1", count)
	}
	by := strings.ToLower(states.Str(args, "by", "cpu"))
	switch by {
	case "cpu", "memory", "mem":
	default:
		return nil, fmt.Errorf("`by` is %q; it is cpu or memory", by)
	}

	procs, err := psList(c)
	if err != nil {
		return nil, err
	}
	// Sorting by a number this node's ps cannot report would return the
	// first `count` processes in whatever order they arrived and call
	// them the busiest. BusyBox's ps refuses `%cpu` outright, so on
	// Alpine this refuses by name instead -- `by: memory` sorts on RSS,
	// which BusyBox does report, and still works there.
	if by == "cpu" && len(procs) > 0 && !procs[0].PercentsKnown {
		return nil, errors.New(
			"this node's ps cannot report %cpu -- it is BusyBox's, whose ps takes no such " +
				"column -- so the busiest by CPU cannot be answered here. `by: memory` sorts " +
				"on RSS, which it does report")
	}
	sort.SliceStable(procs, func(i, j int) bool {
		if by == "cpu" {
			return procs[i].CPU > procs[j].CPU
		}
		return procs[i].RSS > procs[j].RSS
	})
	if len(procs) > int(count) {
		procs = procs[:count]
	}
	return psMaps(procs), nil
}

func psKillPIDFn(c *exec.Context, args *value.Map) (any, error) {
	pid := states.Int(args, "pid", 0)
	if pid <= 0 {
		return nil, fmt.Errorf("a process ID is needed")
	}
	signal, err := psSignal(states.Str(args, "signal", "TERM"))
	if err != nil {
		return nil, err
	}
	procs, err := psList(c)
	if err != nil {
		return nil, err
	}
	var target *psProcess
	for i := range procs {
		if procs[i].PID == int64(pid) {
			target = &procs[i]
			break
		}
	}
	if target == nil {
		return nil, fmt.Errorf("no process %d is running", pid)
	}
	if err := psRefuseProtected(signal, []psProcess{*target}, states.Bool(args, "force", false)); err != nil {
		return nil, err
	}
	if c.Test {
		c.Logf("info", "would send %s to %d (%s)", signal, pid, target.Name())
		return true, nil
	}
	return psSignalPID(c, int64(pid), signal)
}

func psPkillFn(c *exec.Context, args *value.Map) (any, error) {
	signal, err := psSignal(states.Str(args, "signal", "TERM"))
	if err != nil {
		return nil, err
	}
	matched, err := psMatch(c, args)
	if err != nil {
		return nil, err
	}
	if len(matched) == 0 {
		// Refused rather than reported as nothing to do. A pattern
		// matching no process is far more often a misspelling than a
		// tidy machine, and `pgrep` is how a tree asks the question
		// without the answer being an action.
		return nil, fmt.Errorf("no process matches %q", states.Str(args, "pattern", ""))
	}

	if err := psRefuseProtected(signal, matched, states.Bool(args, "force", false)); err != nil {
		return nil, err
	}

	killed := value.NewMap(len(matched))
	for _, p := range matched {
		if c.Test {
			killed.Set(strconv.FormatInt(p.PID, 10), p.Name())
			continue
		}
		if _, err := psSignalPID(c, p.PID, signal); err != nil {
			return nil, err
		}
		killed.Set(strconv.FormatInt(p.PID, 10), p.Name())
	}
	if c.Test {
		c.Logf("info", "would send %s to %d process(es)", signal, killed.Len())
	}
	return killed, nil
}

// psSignalPID sends one signal through `kill`.
//
// Through the program rather than through os.Process.Signal, because
// the module's whole reading side is the system's own view of the
// process table and mixing the two would mean a pid read from `ps` and
// signalled through a Go handle that was never opened. `kill` is also
// where a permission failure comes back in the words an operator will
// recognise.
// psRefuseProtected refuses a signal that would reach init or the process
// running this function, unless the caller said `force`.
//
// Neither is ever the intended target of a pattern. A `pkill` whose
// pattern is a little wide -- `.*`, or the name of the tree's own agent --
// matched them, and Salt's ps.pkill signalled them without a word: init's
// answer to TERM is a reboot or nothing, and the node's own process is
// the one that would have reported the result. The refusal is of the
// whole call, not a quiet skip of those two, because a call that did half
// of what its pattern said is harder to read afterwards than one that
// did none.
//
// Signal 0 is exempt: it signals nothing and is how a process is asked
// about. sshd is not on the list. Whether to guard a process by its name
// is a different decision from guarding two that are never right, and it
// would refuse `pkill -HUP sshd`, which is the usual way to reload it.
func psRefuseProtected(signal string, procs []psProcess, force bool) error {
	if force || signal == "0" {
		return nil
	}
	self := int64(os.Getpid())
	var hit []string
	for _, p := range procs {
		switch p.PID {
		case 1:
			hit = append(hit, "1 (init)")
		case self:
			hit = append(hit, fmt.Sprintf("%d (this node)", p.PID))
		}
	}
	if len(hit) == 0 {
		return nil
	}
	return fmt.Errorf("refusing to send %s to %s; `force: True` says it was meant",
		signal, strings.Join(hit, " and "))
}

func psSignalPID(c *exec.Context, pid int64, signal string) (any, error) {
	res, err := c.Run(exec.Command{Argv: []string{"kill", "-" + signal, strconv.FormatInt(pid, 10)},
		IgnoreExitCode: true})
	if err != nil {
		return nil, err
	}
	if res.Code != 0 {
		return nil, fmt.Errorf("signalling %d: %s", pid, firstLine(res.Stderr))
	}
	return true, nil
}

// psSignal normalises a signal name.
//
// A name, a number, and a name with the SIG prefix are all spellings an
// existing tree uses, and `kill` accepts the bare name and the number
// on every unix. A signal this does not recognise is refused rather
// than passed through, because `kill -0` and `kill -9` differ by one
// character and one of them is a question.
func psSignal(raw string) (string, error) {
	name := strings.ToUpper(strings.TrimSpace(raw))
	if name == "" {
		return "TERM", nil
	}
	if n, err := strconv.Atoi(name); err == nil {
		if n < 0 || n > 64 {
			return "", fmt.Errorf("signal %d is outside the range a unix has", n)
		}
		return strconv.Itoa(n), nil
	}
	name = strings.TrimPrefix(name, "SIG")
	for _, known := range psSignals {
		if name == known {
			return name, nil
		}
	}
	return "", fmt.Errorf("%q is not a signal this build will send; it sends %s, or a number",
		raw, strings.Join(psSignals, ", "))
}

// psSignals is the set every unix has under the same name. The
// platform-specific ones are left out on purpose: a tree naming SIGINFO
// would work on a BSD and fail on Linux, and the failure would be at
// the moment it was needed.
var psSignals = []string{"HUP", "INT", "QUIT", "KILL", "TERM", "USR1", "USR2", "STOP", "CONT", "0"}
