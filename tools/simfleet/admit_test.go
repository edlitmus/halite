package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// counts is a hub whose admitted count is read from a script, one value
// a scrape; past its end it repeats the last.
func counts(script ...any) func(context.Context) (int, error) {
	i := 0
	return func(context.Context) (int, error) {
		v := script[min(i, len(script)-1)]
		i++
		if err, ok := v.(error); ok {
			return 0, err
		}
		return v.(int), nil
	}
}

func TestTheWaitEndsWhenTheHubHasAdmittedEnough(t *testing.T) {
	a, err := waitAdmitted(context.Background(), counts(0, 7, 12, 20), 20, time.Millisecond, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if !a.Met || a.Seen != 20 || a.Scrapes != 4 || a.Want != 20 {
		t.Fatalf("%+v: want met at 20 on the fourth scrape", a)
	}
	if !strings.HasPrefix(a.String(), "the hub had admitted 20 of 20") {
		t.Fatalf("printed %q", a)
	}
}

// A wait that runs out reports the shortfall rather than claiming the
// fleet: this is the case the socket count got wrong.
//
// It reports the last count the hub gave, whichever that was. The test
// used to want 11, the script's third value, from a 1 ms interval inside
// 50 ms; Windows' timers tick in about 15 ms steps, so CI's Windows race
// leg scraped twice, saw 9, and failed (PR 988's run 48592180325). How
// many scrapes fit in the timeout is the clock's business, not what is
// being tested.
func TestAWaitThatRunsOutSaysHowManyWereAdmitted(t *testing.T) {
	script, last := counts(3, 9, 11), -1
	hub := func(ctx context.Context) (int, error) {
		n, err := script(ctx)
		last = n
		return n, err
	}
	a, err := waitAdmitted(context.Background(), hub, 20, time.Millisecond, 50*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	if a.Met || a.Scrapes < 1 || a.Seen != last {
		t.Fatalf("%+v: want not met, and the last count the hub gave (%d)", a, last)
	}
	if want := fmt.Sprintf("NOT ALL ADMITTED: the hub had %d of 20", last); !strings.HasPrefix(a.String(), want) {
		t.Fatalf("printed %q, want it to begin %q", a, want)
	}
}

// A hub that refuses for a while -- one restarting under the kit -- is
// waited through; one that never answers is an error naming why.
func TestAFailedScrapeIsRetriedAndANeverAnsweringHubIsAnError(t *testing.T) {
	refused := errors.New("connection refused")
	a, err := waitAdmitted(context.Background(), counts(refused, refused, 20), 20, time.Millisecond, time.Minute)
	if err != nil || !a.Met || a.Scrapes != 3 {
		t.Fatalf("%+v, %v: want met on the third scrape", a, err)
	}
	_, err = waitAdmitted(context.Background(), counts(refused), 20, time.Millisecond, 20*time.Millisecond)
	if err == nil || !strings.Contains(err.Error(), "connection refused") || !strings.Contains(err.Error(), connectedMetric) {
		t.Fatalf("got %v, want the scrape's own error", err)
	}
}
