package main

import (
	"context"
	"strings"

	"github.com/halostat/halostat/internal/debugsock"
)

// startDebugSocket opens the opt-in profiling socket (SPEC 26.5) when
// `debug_socket` names a path, and returns the function that stops it and
// waits until the socket file is gone. The function is safe to call when
// nothing was opened.
//
// Only the agent has one. A one-shot `halostat-node call` lasts a fraction of
// a second, and a profile of it is a profile of a command that has already
// returned; the investigation this exists for (issue 1055: what a node
// spends per job) needs a process that stays up through the jobs.
//
// Unlike the hub, a failure here is a warning and not an exit. The hub's
// configuration is read by an operator at a terminal; a node's arrives from
// the hub, and a node that refuses to start over a diagnostic setting is one
// no highstate can reach to take the setting out again. The metrics
// listener is treated the same way (see metricsFailed in runConnect).
//
// For the same reason `debug_mutex_fraction` and `debug_block_rate` without
// `debug_socket` are not applied, rather than stopping the node: they cost
// the process time and nothing could read what they record, and the warning
// says which setting to add or remove.
func (n *node) startDebugSocket(ctx context.Context) (stop func()) {
	mutex, block := n.cfg.Int("debug_mutex_fraction", 0), n.cfg.Int("debug_block_rate", 0)
	path := strings.TrimSpace(n.cfg.String("debug_socket", ""))
	if path == "" {
		if mutex != 0 || block != 0 {
			n.log.Warn("debug_mutex_fraction and debug_block_rate are ignored without debug_socket: "+
				"nothing could read the profiles they turn on, and they cost the node time",
				"debug_mutex_fraction", mutex, "debug_block_rate", block)
		}
		return func() {}
	}

	socket, err := debugsock.Open(path, mutex, block)
	if err != nil {
		n.log.Warn("the profiling socket is not serving", "socket", path, "error", err.Error())
		return func() {}
	}
	n.log.Info("serving runtime profiles on a socket only this account can open",
		"socket", path, "mutex_fraction", mutex, "block_rate_ns", block)

	// Its own context, so that the socket is removed on every way out of
	// runConnect, including the returns that end the agent without the
	// signal context having been cancelled.
	serveCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := socket.Serve(serveCtx); err != nil {
			n.log.Warn("the profiling socket stopped", "socket", socket.Path, "error", err.Error())
		}
	}()
	return func() {
		cancel()
		<-done
	}
}
