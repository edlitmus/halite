package log

import (
	"io"
	"sync"
)

// lineWriter is the one writer a logger and every child With makes from it
// share, and the only thing that writes to it.
//
// It held a mutex across each line's write, so a busy process wrote its
// log a line at a time with everybody else queued on the lock: on r720, a
// relay filing a million returns from 25,000 nodes spent 36% of all the
// time its goroutines waited on any lock waiting on this one (DIVERGENCE
// 5.808.19). Now the first caller with nothing in flight writes; every
// caller that arrives meanwhile queues its line; and the next caller
// writes the whole queue in one call, as the event bus and job.returnLog
// do (5.769). An idle logger writes a line at a time, as before.
//
// What issue 614 needed still holds: one write at a time to out, and the
// lines in the order their callers queued them. A caller still returns
// only once its own line has been written, so a log line a caller wrote
// before it exits, or before it does what the line describes, has reached
// the sink by then.
type lineWriter struct {
	out io.Writer

	mu      sync.Mutex
	leading bool
	queue   []*pendingLine
}

type pendingLine struct {
	line string
	// done is sent true when this line is written, or false when this
	// caller is to write the queue. Buffered for one, so the writer never
	// waits on a caller.
	done chan bool
}

// maxLineBatch is the most a single Write carries. A queue longer than
// that is written in several, in order, by the same leader.
const maxLineBatch = 1 << 20

// writeLine writes one line, with its newline, and returns once it is
// written. Errors are dropped, as fmt.Fprintln's were: a logger has
// nowhere to report that it cannot log.
func (w *lineWriter) writeLine(line string) {
	p := &pendingLine{line: line, done: make(chan bool, 1)}
	w.mu.Lock()
	w.queue = append(w.queue, p)
	if w.leading {
		w.mu.Unlock()
		if <-p.done {
			return
		}
	} else {
		w.leading = true
		w.mu.Unlock()
	}

	w.mu.Lock()
	batch := w.queue
	w.queue = nil
	w.mu.Unlock()

	w.write(batch)

	w.mu.Lock()
	var next *pendingLine
	if len(w.queue) > 0 {
		next = w.queue[0]
	} else {
		w.leading = false
	}
	w.mu.Unlock()
	for _, q := range batch {
		q.done <- true
	}
	if next != nil {
		next.done <- false
	}
	<-p.done
}

func (w *lineWriter) write(batch []*pendingLine) {
	n := 0
	for _, q := range batch {
		n += len(q.line) + 1
	}
	buf := make([]byte, 0, min(n, maxLineBatch))
	for _, q := range batch {
		if len(buf) > 0 && len(buf)+len(q.line)+1 > maxLineBatch {
			_, _ = w.out.Write(buf)
			buf = buf[:0]
		}
		buf = append(buf, q.line...)
		buf = append(buf, '\n')
	}
	if len(buf) > 0 {
		_, _ = w.out.Write(buf)
	}
}
