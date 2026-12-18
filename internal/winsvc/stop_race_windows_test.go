package winsvc

import (
	"errors"
	"testing"

	"golang.org/x/sys/windows"
)

// stopScript stands in for the manager: each stop is answered from
// refusals in turn, and each state read from states.
type stopScript struct {
	refusals []error
	states   []uint32
	stops    int
	settled  bool
}

func (s *stopScript) install(t *testing.T) {
	t.Helper()
	wasStop, wasState, wasSettle := sendStop, stateOf, settleTo
	t.Cleanup(func() { sendStop, stateOf, settleTo = wasStop, wasState, wasSettle })
	sendStop = func(windows.Handle) error {
		err := s.refusals[min(s.stops, len(s.refusals)-1)]
		s.stops++
		return err
	}
	reads := 0
	stateOf = func(string, windows.Handle) (uint32, error) {
		state := s.states[min(reads, len(s.states)-1)]
		reads++
		return state, nil
	}
	settleTo = func(string, windows.Handle, uint32) error {
		s.settled = true
		return nil
	}
}

// A stop sent while the service is starting is refused. If the start
// finishes before the state is read, the service reads as RUNNING, which
// is settled. That is not a service refusing a stop: the stop is sent
// again, and this time it is accepted (issue 1216, which the Fleet
// workflow's Windows leg hit once).
func TestAStopRefusedDuringAStartThatThenFinishesIsSentAgain(t *testing.T) {
	s := &stopScript{
		refusals: []error{windows.ERROR_INVALID_SERVICE_CONTROL, nil},
		states:   []uint32{windows.SERVICE_RUNNING},
	}
	s.install(t)
	if err := (&manager{}).stopOpened("probe", 0); err != nil {
		t.Fatalf("a stop refused just before the start finished was not sent again: %v", err)
	}
	if s.stops != 2 || !s.settled {
		t.Errorf("stops sent %d, waited for stopped %v; want 2 and true", s.stops, s.settled)
	}
}

// A service that refuses a stop while settled, twice, is reported as
// refusing it, as before.
func TestAServiceThatRefusesAStopWhileRunningIsReported(t *testing.T) {
	s := &stopScript{
		refusals: []error{windows.ERROR_INVALID_SERVICE_CONTROL},
		states:   []uint32{windows.SERVICE_RUNNING},
	}
	s.install(t)
	err := (&manager{}).stopOpened("probe", 0)
	if !errors.Is(err, windows.ERROR_INVALID_SERVICE_CONTROL) {
		t.Fatalf("a service that refuses a stop returned %v", err)
	}
	if s.stops != 2 {
		t.Errorf("stops sent %d, want 2: one retry, then the refusal stands", s.stops)
	}
}
