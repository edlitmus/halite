package main

import (
	"net"
	"testing"
	"time"
)

// The metrics listener holds at most its cap of connections, and takes
// another only when one closes. It took any number, each held as long as
// the peer liked, inside the root agent (finding 95 of the 2026-12-10
// audit, DIVERGENCE 5.936).
func TestTheMetricsListenerHoldsAtMostItsCap(t *testing.T) {
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln := newLimitedListener(raw, 2)
	defer ln.Close()
	accepted := make(chan net.Conn, 8)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()
	for i := 0; i < 3; i++ {
		c, err := net.Dial("tcp", raw.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
	}
	var held []net.Conn
	for i := 0; i < 2; i++ {
		select {
		case c := <-accepted:
			held = append(held, c)
		case <-time.After(5 * time.Second):
			t.Fatalf("only %d of the first two connections were accepted", i)
		}
	}
	select {
	case <-accepted:
		t.Fatal("a third connection was accepted with two held")
	case <-time.After(300 * time.Millisecond):
	}
	held[0].Close()
	select {
	case c := <-accepted:
		c.Close()
	case <-time.After(5 * time.Second):
		t.Fatal("closing a held connection did not let the waiting one in")
	}
	held[1].Close()
}
