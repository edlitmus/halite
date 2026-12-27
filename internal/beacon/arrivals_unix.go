//go:build freebsd || darwin || linux

package beacon

import (
	"errors"
	"fmt"

	"golang.org/x/sys/unix"
)

// arrivals runs a notifier's drain as the kernel posts changes, into its
// feed, so that the feed can decide about each change when it happens
// (issue 1278). drain is the watcher's own: it keeps the watches in step
// and returns the events in what it read, and is called only under
// feed.mu.
//
// It sleeps in poll(2) on the beacon's descriptor and a pipe that stop
// writes to: a kqueue descriptor is pollable, as inotify's and fanotify's
// are. Nothing wakes it but a change or stop, which matters on a node
// whose idle cost is a SPEC 30 row (5.993).
type arrivals struct {
	feed  *changeFeed
	drain func() ([]Event, error)
	fd    int
	wake  [2]int
	done  chan struct{}
	// failure is why the reader stopped by itself, given to the next poll,
	// which starts it again.
	failure error
}

// newArrivals opens the pipe, before the watcher opens its watches: short
// of descriptors, it is a watch that should be refused and reported as
// watch_limit, not the whole beacon.
func newArrivals(in *Instance) (*arrivals, error) {
	a := &arrivals{feed: newChangeFeed(in)}
	if err := unix.Pipe(a.wake[:]); err != nil {
		return nil, fmt.Errorf("the pipe that stops a notifier's reader: %w", err)
	}
	for _, p := range a.wake {
		unix.CloseOnExec(p)
	}
	return a, nil
}

func (a *arrivals) start(fd int, drain func() ([]Event, error)) {
	a.fd, a.drain, a.done = fd, drain, make(chan struct{})
	go a.read()
}

func (a *arrivals) read() {
	defer close(a.done)
	fds := []unix.PollFd{{Fd: int32(a.fd), Events: unix.POLLIN}, {Fd: int32(a.wake[0]), Events: unix.POLLIN}}
	for {
		_, err := unix.Poll(fds, -1)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if fds[1].Revents != 0 {
			return
		}
		if fds[0].Revents&(unix.POLLERR|unix.POLLHUP|unix.POLLNVAL) != 0 {
			// Draining it would read nothing, and polling it would
			// return at once for ever.
			err = errors.New("the beacon's descriptor reported an error; the next poll reads it again")
		}
		a.feed.mu.Lock()
		if err == nil {
			var events []Event
			events, err = a.drain()
			a.feed.add(events)
		}
		if err != nil {
			a.failure = err
		}
		a.feed.mu.Unlock()
		if err != nil {
			return
		}
	}
}

// poll is the beacon's poll: whatever the reader has not yet drained, and
// whatever the watcher's retries find, then no more than budget events.
func (a *arrivals) poll(budget int) ([]Event, error) {
	a.feed.mu.Lock()
	defer a.feed.mu.Unlock()
	if err := a.failure; err != nil {
		// Said once, and read again: a failed read was returned by one poll
		// and retried by the next before there was a reader, and should be
		// still.
		a.failure, a.done = nil, make(chan struct{})
		go a.read()
		return nil, err
	}
	events, err := a.drain()
	if err != nil {
		return nil, err
	}
	a.feed.add(events)
	return a.feed.take(budget), nil
}

// stop ends the reader and gives back the pipe. The watcher's own
// descriptors are closed after it, by the caller, so the reader never
// polls a closed one.
func (a *arrivals) stop() {
	if a.done != nil {
		_, _ = unix.Write(a.wake[1], []byte{0})
		<-a.done
	}
	unix.Close(a.wake[0])
	unix.Close(a.wake[1])
}
