package bridge

import (
	"github.com/halostat/halostat/ext"

	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Options is how one extension process is started.
type Options struct {
	// Path is the executable.
	Path string
	// Kind is the extension kind named in the hello frame — `module`,
	// `returner`, and the rest of SPEC 24.2's list.
	Kind string
	// WorkDir is the process's working directory and, under the
	// sandbox, the only place it may write.
	WorkDir string
	// Env is the whole environment. Not appended to the host's: an
	// extension inheriting the agent's environment inherits whatever
	// credentials are in it.
	Env []string
	// Timeout bounds one call. Zero takes DefaultTimeout.
	Timeout time.Duration
	// Sandbox restricts the process. Nil runs it with the host's own
	// identity and limits, which is what a development build does and
	// what production must not.
	Sandbox *Sandbox
	// OnLog, OnProgress, and OnEvent receive the streaming frames an
	// extension may emit before its result. Nil discards them.
	OnLog      func(level, message string)
	OnProgress func(done, total int, message string)
	OnEvent    func(tag string, data json.RawMessage)
	// Stderr receives whatever the extension writes there, line by
	// line. An extension that crashes says why on stderr, and losing
	// that leaves "the extension exited" as the whole diagnosis.
	Stderr func(line string)
}

// DefaultTimeout bounds a call that names no timeout of its own.
const DefaultTimeout = 60 * time.Second

// ErrTimeout marks a call that ran out of time, so that a caller
// counting extension timeouts separately -- SPEC 26.2's
// `halostat_ext_timeouts_total` -- can tell one from an extension that
// answered with a failure. Matching the message would work until
// somebody reworded it.
var ErrTimeout = errors.New("the extension ran out of time")

// Process is one running extension.
//
// One call at a time. SPEC 24.2 says concurrency is by process pool
// rather than in-process threading, and the reason is here: an
// extension is arbitrary code in another language, and asking it to be
// thread-safe is asking for a class of bug the host cannot see.
type Process struct {
	opts Options

	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stdout *bufio.Reader

	mu sync.Mutex
	// info is what the extension said about itself at handshake.
	info Info
	// dead records that this process has been killed for a protocol
	// violation or a timeout, so it is not used again.
	dead    bool
	deadFor string
	nextID  int

	// releaseSandbox gives back whatever the platform's confinement
	// holds. It runs once the extension is gone and not before: on
	// Windows the handle it closes is the job object, and closing that
	// while the extension is running is what kills it.
	releaseSandbox func()

	// stderrHead and stderrTail are the beginning and the end of what
	// the extension wrote to stderr, kept so that a process which dies
	// can say why.
	//
	// The Stderr callback above already forwards every line, but a
	// callback is somewhere *else* -- a log, if the host wired one, and
	// nowhere if it did not. What a caller gets is the error, and the
	// error said only "the extension exited without answering". An
	// extension that fails says why on stderr and then exits, so the
	// explanation and the error were arriving by different routes and
	// only one of them reached whoever had to act on it.
	//
	// # Why both ends, and not just the last lines
	//
	// The first cut kept only the last twelve, on the stated grounds
	// that this was "enough for a Go runtime fatal error, which is the
	// shape most likely to be worth reading". It was the wrong end of
	// exactly that shape. A Go fatal prints its message and the
	// crashing goroutine **first** and then dumps every other
	// goroutine, so the last twelve lines of a real one are an idle
	// `net/http` goroutine parked in `selectgo` -- true, and about
	// nothing.
	//
	// That is not a guess. `internal/extpillar`'s end-to-end test has
	// flaked for weeks with "the extension exited without answering",
	// and the three times it flaked after the tail was added it
	// produced precisely that: sixty columns of a goroutine that was
	// waiting, and no sign of what died.
	//
	// So the head is kept whole and the tail is a ring, and what fell
	// between them is counted rather than passed over in silence.
	//
	// `internal/extconform` keeps the first twenty lines and no tail,
	// which is the right end for this shape and the wrong one for an
	// extension that logs its way to a quiet death.
	stderrMu    sync.Mutex
	stderrHead  []string
	stderrTail  []string
	stderrCount int
	// stderrDone is closed once the stderr pipe has reached EOF and
	// every line it carried has been recorded.
	stderrDone chan struct{}
}

// stderrHeadLines and stderrTailLines are how much of each end is kept.
//
// The head is the larger because it is where the answer is: a Go fatal
// spends its first line on the message, a blank line, and then the
// crashing goroutine, so fourteen lines reaches the message and the
// frames under it. The tail is smaller and is for the other shape --
// an extension that logs its way along and dies without a dump, where
// the last thing it managed to say is the whole of the evidence.
//
// Both are bounded because an extension that fails in a loop must not
// be able to grow this without limit.
const (
	stderrHeadLines = 14
	stderrTailLines = 6
)

// stderrGrace bounds how long an error message waits for the last of an
// extension's stderr. It is only ever reached when something the
// extension spawned inherited the write end of the pipe and is still
// holding it open; the extension itself is already gone by then.
const stderrGrace = 2 * time.Second

// Info is what an extension declared about itself.
type Info struct {
	Name    string
	Version string
	// Kind is what the host asked for, carried back so a caller that
	// did not ask can report it. An extension does not send its kind:
	// the hello frame names the kind wanted and Serve refuses a
	// mismatch, so what came back is what was asked for.
	Kind string
	// Functions are the signatures of section 15.6, as the extension
	// sent them, in the shape both sides import.
	Functions []ext.Signature
	// Declares is what it says it needs.
	Declares []string
}

// Start launches the extension and completes the handshake.
func Start(ctx context.Context, opts Options) (*Process, error) {
	if opts.Path == "" {
		return nil, errors.New("an extension needs an executable")
	}
	if opts.Timeout <= 0 {
		opts.Timeout = DefaultTimeout
	}

	cmd := exec.Command(opts.Path)
	cmd.Dir = opts.WorkDir
	// The whole environment, never the host's. An extension that
	// inherits the agent's environment inherits whatever is in it.
	cmd.Env = opts.Env
	if cmd.Env == nil {
		cmd.Env = []string{}
	}
	afterStart, releaseSandbox, err := opts.Sandbox.apply(cmd)
	if err != nil {
		return nil, err
	}

	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		releaseSandbox()
		return nil, fmt.Errorf("starting %s: %w", opts.Path, err)
	}
	// The confinement a platform can only apply to a process that
	// exists. A failure here is fatal: an extension that is running and
	// not confined is worse than one that did not start.
	if err := afterStart(); err != nil {
		_ = cmd.Process.Kill()
		releaseSandbox()
		return nil, fmt.Errorf("starting %s: %w", opts.Path, err)
	}

	p := &Process{
		opts: opts, cmd: cmd, stdin: stdin, stdout: bufio.NewReader(stdout),
		releaseSandbox: releaseSandbox,
		stderrDone:     make(chan struct{}),
	}
	go p.drainStderr(stderr)

	if err := p.handshake(ctx); err != nil {
		p.Kill("the handshake failed")
		return nil, err
	}
	return p, nil
}

// Info reports what the extension said about itself.
func (p *Process) Info() Info {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.info
}

// handshake exchanges hello frames.
func (p *Process) handshake(ctx context.Context) error {
	if err := ext.WriteFrame(p.stdin, ext.Frame{
		Kind: ext.FrameHello, Protocol: ext.ProtocolVersion, Ext: p.opts.Kind,
	}); err != nil {
		// An extension that refuses at start can be gone before this
		// write, and the write then fails with EPIPE ahead of anything
		// reading its stderr -- the reason it printed is the diagnosis
		// (5.825).
		return fmt.Errorf("greeting %s: %w%s", p.opts.Path, err, p.saidAfterExit())
	}

	frame, err := p.readWithin(ctx, p.opts.Timeout)
	if err != nil {
		return fmt.Errorf("%s did not answer the handshake: %w", p.opts.Path, err)
	}
	if frame.Kind != ext.FrameHelloOK {
		return fmt.Errorf("%s answered the handshake with a %q frame", p.opts.Path, frame.Kind)
	}
	if frame.Name == "" {
		return fmt.Errorf("%s did not name itself", p.opts.Path)
	}
	p.mu.Lock()
	p.info = Info{
		Name: frame.Name, Version: frame.Version, Kind: p.opts.Kind,
		Functions: frame.Functions, Declares: frame.Declares,
	}
	p.mu.Unlock()
	return nil
}

// Call invokes one function.
//
// A protocol violation kills the process rather than failing the call.
// An extension that sent something the host cannot read has lost track
// of the stream, and the next frame it sends is a response to a
// question nobody asked.
func (p *Process) Call(ctx context.Context, function string, args, kwargs any, callCtx *ext.CallContext) (json.RawMessage, error) {
	p.mu.Lock()
	if p.dead {
		reason := p.deadFor
		p.mu.Unlock()
		return nil, fmt.Errorf("this extension was stopped: %s", reason)
	}
	p.nextID++
	id := fmt.Sprintf("%d", p.nextID)
	p.mu.Unlock()

	timeout := p.opts.Timeout
	if callCtx != nil && callCtx.Timeout > 0 {
		timeout = time.Duration(callCtx.Timeout * float64(time.Second))
	}

	encodedArgs, err := encodeOrNull(args)
	if err != nil {
		return nil, err
	}
	encodedKwargs, err := encodeOrNull(kwargs)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(timeout)
	if err := p.writeWithin(ctx, time.Until(deadline), ext.Frame{
		Kind: ext.FrameCall, ID: id, Function: function,
		Args: encodedArgs, Kwargs: encodedKwargs, Context: callCtx,
	}); err != nil {
		p.Kill(fmt.Sprintf("%s: the call could not be written: %v", function, err))
		return nil, fmt.Errorf("%s: %w", function, err)
	}

	for {
		frame, err := p.readWithin(ctx, time.Until(deadline))
		if err != nil {
			p.Kill(fmt.Sprintf("%s: %v", function, err))
			return nil, fmt.Errorf("%s: %w", function, err)
		}
		// A frame for another call is a stream that has lost its place.
		if frame.ID != "" && frame.ID != id {
			p.Kill("a frame arrived for a call that was not in progress")
			return nil, fmt.Errorf("%s answered call %s while %s was in progress",
				p.opts.Path, frame.ID, id)
		}
		switch frame.Kind {
		case ext.FrameLog:
			if p.opts.OnLog != nil {
				p.opts.OnLog(frame.Level, frame.Message)
			}
		case ext.FrameProgress:
			if p.opts.OnProgress != nil {
				p.opts.OnProgress(frame.Done, frame.Total, frame.Message)
			}
		case ext.FrameEvent:
			if p.opts.OnEvent != nil {
				p.opts.OnEvent(frame.Tag, frame.Data)
			}
		case ext.FrameResult:
			if !frame.OK {
				message := frame.Error
				if message == "" {
					message = "the extension reported a failure and said nothing about it"
				}
				return nil, fmt.Errorf("%s: %s", function, message)
			}
			return frame.Value, nil
		default:
			p.Kill(fmt.Sprintf("an unexpected %q frame", frame.Kind))
			return nil, fmt.Errorf("%s sent a %q frame while answering a call",
				p.opts.Path, frame.Kind)
		}
	}
}

// writeWithin writes one frame, bounded by the same deadline and context
// as the reads that follow it.
//
// The write was not bounded at all. An extension that stopped reading its
// standard input -- wedged, or busy -- let the pipe fill, and a call frame
// larger than the pipe then blocked the caller, a job on the root agent or
// a path in the hub, with no end, holding its pool slot; a few such calls
// stopped every later call to the extension (finding 100 of the 2026-12-10
// audit, DIVERGENCE 5.940). As with a read, a pipe write cannot be
// cancelled: the caller stops waiting, and its Kill, which closes stdin,
// is what ends the write.
func (p *Process) writeWithin(ctx context.Context, timeout time.Duration, frame ext.Frame) error {
	if timeout <= 0 {
		return ErrTimeout
	}
	done := make(chan error, 1)
	go func() { done <- ext.WriteFrame(p.stdin, frame) }()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case err := <-done:
		return err
	case <-timer.C:
		return fmt.Errorf("%w: the extension did not read the call within %s", ErrTimeout, timeout)
	case <-ctx.Done():
		return ctx.Err()
	}
}

// readWithin reads one frame, bounded.
//
// The read runs in a goroutine because a pipe read cannot be cancelled;
// what the timeout does is stop waiting, and the kill that follows is
// what actually ends the read.
func (p *Process) readWithin(ctx context.Context, timeout time.Duration) (ext.Frame, error) {
	if timeout <= 0 {
		return ext.Frame{}, ErrTimeout
	}
	type outcome struct {
		frame ext.Frame
		err   error
	}
	done := make(chan outcome, 1)
	go func() {
		frame, err := ext.ReadFrame(p.stdout)
		done <- outcome{frame, err}
	}()

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case got := <-done:
		if got.err != nil {
			if errors.Is(got.err, io.EOF) {
				return ext.Frame{}, fmt.Errorf("the extension exited without answering%s", p.saidAfterExit())
			}
			if errors.Is(got.err, io.ErrUnexpectedEOF) {
				return ext.Frame{}, fmt.Errorf("the extension exited part-way through a frame%s", p.saidAfterExit())
			}
			return ext.Frame{}, got.err
		}
		return got.frame, nil
	case <-timer.C:
		return ext.Frame{}, fmt.Errorf("%w: it did not answer within %s%s", ErrTimeout, timeout, p.said())
	case <-ctx.Done():
		return ext.Frame{}, ctx.Err()
	}
}

// Kill ends the process.
//
// SIGTERM then SIGKILL, as SPEC 24.3 asks: an extension holding a lock
// or a partial write is given the chance to finish, and one that
// ignores it is stopped anyway. The grace period is short because the
// caller is waiting.
func (p *Process) Kill(reason string) {
	p.mu.Lock()
	if p.dead {
		p.mu.Unlock()
		return
	}
	p.dead, p.deadFor = true, reason
	p.mu.Unlock()

	_ = p.stdin.Close()
	if p.cmd.Process == nil {
		return
	}
	_ = p.cmd.Process.Signal(syscall.SIGTERM)
	// And everything the extension started. The sandbox puts it in a group
	// of its own so that a kill could reach its children, and the kill was
	// sent to the extension alone: every timed-out extension that had
	// forked left its children running, outside the pool's bound, as its
	// account or as root, holding the stderr pipe (finding 101 of the
	// 2026-12-10 audit, DIVERGENCE 5.941).
	signalGroup(p.cmd.Process, syscall.SIGTERM)

	exited := make(chan struct{})
	go func() { _, _ = p.cmd.Process.Wait(); close(exited) }()
	select {
	case <-exited:
	case <-time.After(2 * time.Second):
		_ = p.cmd.Process.Kill()
		<-exited
	}
	// A child that outlived the extension's own exit gets no grace of
	// its own: the caller has waited once already.
	signalGroup(p.cmd.Process, syscall.SIGKILL)
	if p.releaseSandbox != nil {
		p.releaseSandbox()
		p.releaseSandbox = nil
	}
}

// Close asks the extension to exit and then makes sure it has.
func (p *Process) Close() {
	p.mu.Lock()
	dead := p.dead
	p.mu.Unlock()
	if !dead {
		_ = ext.WriteFrame(p.stdin, ext.Frame{Kind: ext.FrameShutdown})
	}
	p.Kill("the host is shutting down")
}

// Dead reports whether this process has been stopped, and why.
func (p *Process) Dead() (bool, string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.dead, p.deadFor
}

func (p *Process) drainStderr(r io.Reader) {
	defer close(p.stderrDone)
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 4096), 64<<10)
	for scanner.Scan() {
		line := scanner.Text()
		p.recordStderr(line)
		if p.opts.Stderr != nil {
			p.opts.Stderr(line)
		}
	}
}

// recordStderr fills the head first and then rolls the tail, counting
// everything so that what fell between them can be named.
func (p *Process) recordStderr(line string) {
	if strings.TrimSpace(line) == "" {
		return
	}
	p.stderrMu.Lock()
	defer p.stderrMu.Unlock()
	p.stderrCount++
	if len(p.stderrHead) < stderrHeadLines {
		p.stderrHead = append(p.stderrHead, line)
		return
	}
	p.stderrTail = append(p.stderrTail, line)
	if len(p.stderrTail) > stderrTailLines {
		p.stderrTail = p.stderrTail[len(p.stderrTail)-stderrTailLines:]
	}
}

// saidAfterExit is said() for a process that has already gone.
//
// stdout and stderr are two pipes drained by two goroutines, and
// nothing orders them against each other. An extension that writes its
// reason and then exits can have the EOF on stdout observed before the
// drain has scanned that reason, and the error is then built from an
// empty tail -- the diagnosis missing again, arriving by a race rather
// than by omission. The FIPS leg caught it the day the tail merged.
//
// Waiting is safe here because the extension is gone: its end of the
// pipe is closed, so the drain reaches EOF and returns.
func (p *Process) saidAfterExit() string {
	timer := time.NewTimer(stderrGrace)
	defer timer.Stop()
	select {
	case <-p.stderrDone:
	case <-timer.C:
	}
	return p.said()
}

// said renders what the extension wrote to stderr, for an error message,
// or "" if it wrote nothing.
//
// A gap between the two ends is stated rather than elided. An error
// that silently joins a first line to a last one reads as consecutive,
// and somebody will eventually reason about two lines that had a
// thousand between them.
func (p *Process) said() string {
	p.stderrMu.Lock()
	defer p.stderrMu.Unlock()
	kept := len(p.stderrHead) + len(p.stderrTail)
	if kept == 0 {
		return ""
	}
	parts := make([]string, 0, kept+1)
	parts = append(parts, p.stderrHead...)
	if dropped := p.stderrCount - kept; dropped > 0 {
		parts = append(parts, fmt.Sprintf("... %d more lines ...", dropped))
	}
	parts = append(parts, p.stderrTail...)
	return "; it wrote to stderr: " + strings.Join(parts, " | ")
}

func encodeOrNull(v any) (json.RawMessage, error) {
	if v == nil {
		return nil, nil
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return raw, nil
}
