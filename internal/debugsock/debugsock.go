// Package debugsock is the opt-in profiling endpoint of the hub and of the
// node agent (SPEC 26.5). Both binaries open it the same way, so the one
// implementation lives here rather than being copied into each.
package debugsock

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/http/pprof"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/halostat/halostat/internal/atomicfile"
)

// Socket is the opt-in profiling endpoint (SPEC 26.5): Go's runtime
// profiles -- CPU, heap, goroutines, mutex and block contention, execution
// traces -- served over HTTP on a Unix socket that only the serving
// process's own account can open.
//
// It exists because every scale investigation so far needed a profile, and
// each one got it from a build patched for the occasion and never
// committed (issue 718, 2026-11-27): the binary profiled was not the one
// that ships, and the next investigation had to patch it again. The hub
// had the endpoint first; a node's CPU per job could not be measured
// without the same patched build (issue 1055).
//
// Why a socket and not a port. A profile says at least as much as the
// metrics exposition, which the hub serves only behind a certificate and a
// node serves with no plaintext mode at all (`metrics_tls_cert`): a
// goroutine dump carries every request in flight and the values on its
// stack, and `cmdline` is the process's argument list. A loopback port is
// reachable by every account on the machine. A socket of mode 600 is
// reachable by the serving account and root, which are the two that could
// read the process's memory anyway, and it needs no certificate to be
// provisioned for an investigation that is usually urgent.
type Socket struct {
	// Path is where the socket was bound, for the caller's log line.
	Path string
	// made is the socket file as it was renamed into place, to tell it
	// from one a later process put at the same path.
	made fs.FileInfo
	ln   *net.UnixListener
	srv  *http.Server
}

// Open binds the socket at path, mode 600, and sets the mutex
// and block profiling rates. It serves nothing until Serve is called.
//
// The socket is bound inside a private directory (mode 700, made beside
// the final path), made 600 there, and only then renamed into place. A
// socket bound at its final path is created with the process's umask --
// usually 755 -- and stays connectable by anyone until a chmod after it;
// the private directory closes that window, because nobody but the
// serving account can reach a name inside it.
//
// An existing file at path is replaced only if it is a socket, which is
// what a process killed without its shutdown leaves behind. Anything else is
// refused: an operator who pointed debug_socket at a real file did not
// mean to lose it.
func Open(path string, mutexFraction, blockRate int64) (*Socket, error) {
	if runtime.GOOS == "windows" {
		return nil, errors.New("debug_socket is not built on Windows: the socket's access is " +
			"set by its mode, which Windows does not apply")
	}
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("debug_socket %q must be an absolute path", path)
	}
	if mutexFraction < 0 {
		return nil, fmt.Errorf("debug_mutex_fraction %d cannot be negative", mutexFraction)
	}
	if blockRate < 0 {
		return nil, fmt.Errorf("debug_block_rate %d cannot be negative", blockRate)
	}
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&fs.ModeSocket == 0 {
			return nil, fmt.Errorf("debug_socket %s exists and is not a socket; it is left as it is", path)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("debug_socket: %w", err)
	}

	private, err := os.MkdirTemp(filepath.Dir(path), ".halostat-debug-")
	if err != nil {
		return nil, fmt.Errorf("debug_socket: making a private directory beside %s: %w", path, err)
	}
	defer os.RemoveAll(private)
	staged := filepath.Join(private, "s")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: staged, Net: "unix"})
	if err != nil {
		return nil, fmt.Errorf("debug_socket: %w", err)
	}
	// The listener would unlink the name it was bound to, which after the
	// rename is not the socket's name; removeSocket does it instead.
	ln.SetUnlinkOnClose(false)
	if err := os.Chmod(staged, 0o600); err != nil {
		ln.Close()
		return nil, fmt.Errorf("debug_socket: %w", err)
	}
	if err := atomicfile.Rename(staged, path); err != nil {
		ln.Close()
		return nil, fmt.Errorf("debug_socket: moving the socket to %s: %w", path, err)
	}
	made, err := os.Lstat(path)
	if err != nil {
		ln.Close()
		return nil, fmt.Errorf("debug_socket: %w", err)
	}

	runtime.SetMutexProfileFraction(int(mutexFraction))
	runtime.SetBlockProfileRate(int(blockRate))

	mux := http.NewServeMux()
	mux.HandleFunc("/debug/pprof/", pprof.Index)
	mux.HandleFunc("/debug/pprof/cmdline", pprof.Cmdline)
	mux.HandleFunc("/debug/pprof/profile", pprof.Profile)
	mux.HandleFunc("/debug/pprof/symbol", pprof.Symbol)
	mux.HandleFunc("/debug/pprof/trace", pprof.Trace)
	return &Socket{
		Path: path,
		made: made,
		ln:   ln,
		// No WriteTimeout: a CPU profile or a trace is written after the
		// number of seconds the caller asked for, and pprof refuses a
		// request longer than the server's WriteTimeout.
		srv: &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second},
	}, nil
}

// Serve answers on the socket until ctx ends, then removes it.
func (d *Socket) Serve(ctx context.Context) error {
	done := make(chan error, 1)
	go func() { done <- d.srv.Serve(d.ln) }()
	select {
	case <-ctx.Done():
		// A profile being written is cut short: the process is stopping, and
		// a profile of its shutdown is not what anyone asked for.
		shut, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = d.srv.Shutdown(shut)
		d.srv.Close()
		<-done
		d.removeSocket()
		return nil
	case err := <-done:
		d.removeSocket()
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

// removeSocket unlinks the socket if the name is still this one's: a
// second process started against the same path will have replaced it, and its
// socket is not this one's to remove.
func (d *Socket) removeSocket() {
	if there, err := os.Lstat(d.Path); err == nil && os.SameFile(d.made, there) {
		os.Remove(d.Path)
	}
}
