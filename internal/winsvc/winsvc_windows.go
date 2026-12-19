//go:build windows

package winsvc

import (
	"fmt"
	"sort"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// settleTimeout bounds how long a start or a stop is waited on.
//
// A service that reports START_PENDING and never arrives is a real
// condition — a dependency that is not there, a binary that is missing —
// and a state run that blocked on it forever would take the highstate
// with it. Long enough for a database to open its files, short enough
// that a wedged service is reported rather than waited on.
const settleTimeout = 90 * time.Second

// pollInterval is how often a pending service is asked again. The
// manager offers a hint for this and most services do not set it, so a
// fixed interval that is short enough to feel immediate is better than
// one derived from a number that is usually zero.
const pollInterval = 200 * time.Millisecond

// Status is what the manager knows about one service.
type Status struct {
	Name string
	// DisplayName is the name the services console shows, which is what
	// an operator recognises and not what a state names.
	DisplayName string
	// State is "running", "stopped", or one of the pending states.
	State string
	// StartType is "auto", "auto_delayed", "manual", "disabled",
	// "boot" or "system".
	StartType string
	// PID is the process, or zero when it is not running.
	PID uint32
	// BinaryPath is the command the manager runs.
	BinaryPath string
	// Account is the identity it runs as.
	Account string
	// Description is the prose the console shows.
	Description string
	// ConfigErr is set when the status above was read but the
	// configuration -- StartType, Account, BinaryPath, DisplayName,
	// Description -- could not be. State and PID are still real; the
	// rest of this struct is the zero value, not a fact, and a caller
	// reading one of those fields should check this first rather than
	// trust an empty string or a false boolean (issue 608 item 5, lead
	// L22).
	ConfigErr error
}

// manager is an open handle to the service control manager.
type manager struct{ handle windows.Handle }

// openManager connects to the local manager.
//
// It asks for SC_MANAGER_CONNECT and SC_MANAGER_ENUMERATE_SERVICE and
// nothing more, for writes as well as reads. The manager's own rights
// are about the manager -- creating a service, locking the database,
// listing -- and starting, stopping or reconfiguring one service is
// decided by that service's access list when it is opened, not here.
//
// Writes used to add SC_MANAGER_ALL_ACCESS, which nothing below uses and
// which only an administrator holds, so an account granted start and
// stop on one service by that service's access list -- the delegation
// Windows has offered since NT, and what `sc.exe sdset` writes -- was
// refused at this call before the grant was ever looked at (issue 608
// item 5, lead L23). The two rights asked for here are granted to every
// authenticated user by the manager's default descriptor.
func openManager() (*manager, error) {
	access := uint32(windows.SC_MANAGER_CONNECT | windows.SC_MANAGER_ENUMERATE_SERVICE)
	h, err := windows.OpenSCManager(nil, nil, access)
	if err != nil {
		return nil, fmt.Errorf("connecting to the service control manager: %w%s", err, adminHint(err))
	}
	return &manager{handle: h}, nil
}

func (m *manager) close() { _ = windows.CloseServiceHandle(m.handle) }

// adminHint explains the one failure an operator will meet most.
//
// It names both ways past it. Saying only "this needs administrator
// rights" was true while openManager demanded them; now that a grant on
// the service itself is enough, a message that sends an operator to make
// a service account an administrator would be advice to do the worse of
// two things.
func adminHint(err error) string {
	if err == windows.ERROR_ACCESS_DENIED {
		return " (this needs administrator rights, or a grant to this account on the " +
			"service's own access list, and this process has neither)"
	}
	return ""
}

// openService opens one service by name.
//
// The name is the service's key name, not its display name. They differ
// for most of what ships with Windows — the spooler is `Spooler` and
// shows as "Print Spooler" — so a failure says which of the two it was
// looking for.
func (m *manager) openService(name string, access uint32) (windows.Handle, error) {
	wide, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, err
	}
	h, err := windows.OpenService(m.handle, wide, access)
	if err != nil {
		if err == windows.ERROR_SERVICE_DOES_NOT_EXIST {
			return 0, fmt.Errorf("there is no service called %q on this node "+
				"(this is the service name, not the display name the console shows)", name)
		}
		return 0, fmt.Errorf("opening the service %q: %w%s", name, err, adminHint(err))
	}
	return h, nil
}

// stateName renders a status code.
func stateName(code uint32) string {
	switch code {
	case windows.SERVICE_STOPPED:
		return "stopped"
	case windows.SERVICE_START_PENDING:
		return "starting"
	case windows.SERVICE_STOP_PENDING:
		return "stopping"
	case windows.SERVICE_RUNNING:
		return "running"
	case windows.SERVICE_CONTINUE_PENDING:
		return "resuming"
	case windows.SERVICE_PAUSE_PENDING:
		return "pausing"
	case windows.SERVICE_PAUSED:
		return "paused"
	}
	return fmt.Sprintf("unknown(%d)", code)
}

// startTypeName renders a start type, distinguishing delayed automatic
// start from ordinary automatic start.
//
// They are one code and a separate flag in the manager, and an operator
// reading a state that says `enable: true` needs to know which one the
// host has: a service set to delayed start is enabled, and reporting it
// as `manual` would make a state change it every run.
func startTypeName(code uint32, delayed bool) string {
	switch code {
	case windows.SERVICE_BOOT_START:
		return "boot"
	case windows.SERVICE_SYSTEM_START:
		return "system"
	case windows.SERVICE_AUTO_START:
		if delayed {
			return "auto_delayed"
		}
		return "auto"
	case windows.SERVICE_DEMAND_START:
		return "manual"
	case windows.SERVICE_DISABLED:
		return "disabled"
	}
	return fmt.Sprintf("unknown(%d)", code)
}

// StartTypeCode resolves a start type's name to what the manager stores,
// and whether the delayed flag goes with it.
func StartTypeCode(name string) (code uint32, delayed bool, err error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "auto", "automatic":
		return windows.SERVICE_AUTO_START, false, nil
	case "auto_delayed", "delayed", "automatic_delayed":
		return windows.SERVICE_AUTO_START, true, nil
	case "manual", "demand":
		return windows.SERVICE_DEMAND_START, false, nil
	case "disabled":
		return windows.SERVICE_DISABLED, false, nil
	}
	return 0, false, fmt.Errorf("%q is not a start type; this build understands "+
		"auto, auto_delayed, manual and disabled "+
		"(boot and system are for drivers and are not settable here)", name)
}

// Query reports what the manager knows about one service.
func Query(name string) (Status, error) {
	m, err := openManager()
	if err != nil {
		return Status{}, err
	}
	defer m.close()

	h, err := m.openService(name, windows.SERVICE_QUERY_STATUS|windows.SERVICE_QUERY_CONFIG)
	if err != nil {
		return Status{}, err
	}
	defer windows.CloseServiceHandle(h)
	return statusOf(name, h)
}

func statusOf(name string, h windows.Handle) (Status, error) {
	out := Status{Name: name}

	var raw windows.SERVICE_STATUS_PROCESS
	var needed uint32
	err := windows.QueryServiceStatusEx(h, windows.SC_STATUS_PROCESS_INFO,
		(*byte)(unsafe.Pointer(&raw)), uint32(unsafe.Sizeof(raw)), &needed)
	if err != nil {
		return out, fmt.Errorf("reading the status of %q: %w", name, err)
	}
	out.State = stateName(raw.CurrentState)
	out.PID = raw.ProcessId

	config, err := queryConfig(h)
	if err != nil {
		// The status is the answer to the common question and is
		// already in hand; a configuration this process may not read is
		// not a reason to fail the whole query. It is, however, a reason
		// a caller that reads StartType, Account or the rest below has
		// to be told rather than silently given the zero value: Enabled
		// and Disabled both decide a boolean from StartType alone, and
		// an empty string reads as a confident "no" that this is not.
		out.ConfigErr = err
		return out, nil
	}
	out.DisplayName = windows.UTF16PtrToString(config.DisplayName)
	out.BinaryPath = windows.UTF16PtrToString(config.BinaryPathName)
	out.Account = windows.UTF16PtrToString(config.ServiceStartName)
	out.StartType = startTypeName(config.StartType, delayedStart(h))
	out.Description = description(h)
	return out, nil
}

// queryConfig reads a service's configuration into a buffer of the size
// the manager asks for.
//
// QUERY_SERVICE_CONFIG is a header followed by the strings it points at,
// so the call has to be made twice: once to be told how much room the
// whole thing needs, and once to read it.
//
// A var, not a plain func, so a test can replace it to exercise
// statusOf's ConfigErr path: a healthy service and a normal account
// cannot make the real QueryServiceConfig fail on demand.
var queryConfig = func(h windows.Handle) (*windows.QUERY_SERVICE_CONFIG, error) {
	var needed uint32
	err := windows.QueryServiceConfig(h, nil, 0, &needed)
	if err != nil && err != windows.ERROR_INSUFFICIENT_BUFFER {
		return nil, err
	}
	if needed == 0 {
		return nil, fmt.Errorf("the manager reported no configuration")
	}
	buf := make([]byte, needed)
	config := (*windows.QUERY_SERVICE_CONFIG)(unsafe.Pointer(&buf[0]))
	if err := windows.QueryServiceConfig(h, config, needed, &needed); err != nil {
		return nil, err
	}
	return config, nil
}

// config2 reads one of the extended configuration blocks, which are the
// same two-call shape.
func config2(h windows.Handle, level uint32) ([]byte, error) {
	var needed uint32
	err := windows.QueryServiceConfig2(h, level, nil, 0, &needed)
	if err != nil && err != windows.ERROR_INSUFFICIENT_BUFFER {
		return nil, err
	}
	if needed == 0 {
		return nil, nil
	}
	buf := make([]byte, needed)
	if err := windows.QueryServiceConfig2(h, level, &buf[0], needed, &needed); err != nil {
		return nil, err
	}
	return buf, nil
}

// delayedStart reports whether an automatic service is set to start
// late. Best effort: a service whose flag cannot be read is reported as
// an ordinary automatic start, which is what it is in every respect the
// manager will act on.
func delayedStart(h windows.Handle) bool {
	buf, err := config2(h, windows.SERVICE_CONFIG_DELAYED_AUTO_START_INFO)
	if err != nil || len(buf) < int(unsafe.Sizeof(windows.SERVICE_DELAYED_AUTO_START_INFO{})) {
		return false
	}
	info := (*windows.SERVICE_DELAYED_AUTO_START_INFO)(unsafe.Pointer(&buf[0]))
	return info.IsDelayedAutoStartUp != 0
}

func description(h windows.Handle) string {
	buf, err := config2(h, windows.SERVICE_CONFIG_DESCRIPTION)
	if err != nil || len(buf) < int(unsafe.Sizeof(windows.SERVICE_DESCRIPTION{})) {
		return ""
	}
	info := (*windows.SERVICE_DESCRIPTION)(unsafe.Pointer(&buf[0]))
	return windows.UTF16PtrToString(info.Description)
}

// Running reports whether a service is running.
func Running(name string) (bool, error) {
	s, err := Query(name)
	if err != nil {
		return false, err
	}
	return s.State == "running", nil
}

// Enabled reports whether a service starts on its own at boot.
//
// Automatic, delayed or not. `manual` is not enabled: a service that
// starts only when something asks for it is not one the machine brings
// up, which is what `service.enabled` means everywhere else.
func Enabled(name string) (bool, error) {
	s, err := Query(name)
	if err != nil {
		return false, err
	}
	if s.ConfigErr != nil {
		return false, fmt.Errorf("reading %q's start type: %w", name, s.ConfigErr)
	}
	return s.StartType == "auto" || s.StartType == "auto_delayed", nil
}

// Exists reports whether the manager knows a service at all.
func Exists(name string) bool {
	m, err := openManager()
	if err != nil {
		return false
	}
	defer m.close()
	h, err := m.openService(name, windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return false
	}
	windows.CloseServiceHandle(h)
	return true
}

// Start starts a service and waits for it to be running.
//
// Waiting is the point. StartService returns as soon as the manager has
// launched the process, and a state that reported success there would
// report a database as running while it was still opening its files —
// and the state after it, which requires it, would fail.
//
// The manager answers ERROR_SERVICE_ALREADY_RUNNING for a service that
// is starting or stopping, not only for one that is running, and this
// used to take that answer as success in all three (issue 608 item 5,
// L24). A service somebody else had started was reported running while
// it was still in START_PENDING; one on its way down was reported
// started, and then stopped. So the answer is checked against the state:
// a start in progress is waited for, a stop in progress is waited out
// and the start is asked for again.
func Start(name string) error {
	m, err := openManager()
	if err != nil {
		return err
	}
	defer m.close()

	h, err := m.openService(name, windows.SERVICE_START|windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return err
	}
	defer windows.CloseServiceHandle(h)

	deadline := time.Now().Add(settleTimeout)
	for {
		err := windows.StartService(h, 0, nil)
		if err == nil {
			return settle(name, h, windows.SERVICE_RUNNING)
		}
		if err != windows.ERROR_SERVICE_ALREADY_RUNNING {
			return fmt.Errorf("starting %q: %w%s", name, err, adminHint(err))
		}
		state, err := currentState(name, h)
		if err != nil {
			return err
		}
		switch state {
		case windows.SERVICE_START_PENDING, windows.SERVICE_CONTINUE_PENDING:
			return settle(name, h, windows.SERVICE_RUNNING)
		case windows.SERVICE_STOP_PENDING, windows.SERVICE_STOPPED:
			// Stopping, or stopped between the two calls: wait for the
			// stop to finish and ask again.
		default:
			// Running, or paused, which is not stopped and which a start
			// cannot change; that was the answer before too.
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%q was still %s after %s, so it could not be started",
				name, stateName(state), settleTimeout)
		}
		time.Sleep(pollInterval)
	}
}

// Stop stops a service and waits for it to have stopped.
//
// A service that is starting, stopping, pausing or resuming takes no
// controls, and the manager refuses a stop sent then: with
// ERROR_SERVICE_CANNOT_ACCEPT_CTRL while it is stopping, and -- measured,
// not documented -- with ERROR_INVALID_SERVICE_CONTROL while it is still
// in START_PENDING, the same code a service that can never be stopped
// gets. Both used to be Stop's failure, so `service.dead` failed on a
// node that had just booted, and a second stop failed while the first
// was still finishing (L24). Now a refusal is read against the state: a
// stop in progress is waited for, any other pending state is waited out
// and the stop is sent again, and only a service that is settled and
// still refuses is an error.
func Stop(name string) error {
	m, err := openManager()
	if err != nil {
		return err
	}
	defer m.close()
	return m.stop(name)
}

func (m *manager) stop(name string) error {
	h, err := m.openService(name, windows.SERVICE_STOP|windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return err
	}
	defer windows.CloseServiceHandle(h)
	return m.stopOpened(name, h)
}

// stopOpened is stop on a service already open with SERVICE_STOP and
// SERVICE_QUERY_STATUS. Its own function so that a test can run it
// against a handle nothing opened.
func (m *manager) stopOpened(name string, h windows.Handle) error {
	deadline := time.Now().Add(settleTimeout)
	refusedSettled := false
	for {
		err := sendStop(h)
		switch err {
		case nil:
			return settleTo(name, h, windows.SERVICE_STOPPED)
		case windows.ERROR_SERVICE_NOT_ACTIVE:
			return nil
		case windows.ERROR_DEPENDENT_SERVICES_RUNNING:
			return m.dependentsInTheWay(name, err)
		case windows.ERROR_SERVICE_CANNOT_ACCEPT_CTRL, windows.ERROR_INVALID_SERVICE_CONTROL:
		default:
			return fmt.Errorf("stopping %q: %w%s", name, err, adminHint(err))
		}
		state, qerr := stateOf(name, h)
		if qerr != nil {
			return qerr
		}
		switch {
		case state == windows.SERVICE_STOPPED:
			return nil
		case state == windows.SERVICE_STOP_PENDING:
			return settleTo(name, h, windows.SERVICE_STOPPED)
		case !isPending(state) && refusedSettled:
			// Settled, and it refused again: a service that does not
			// accept a stop at all.
			return fmt.Errorf("stopping %q: %w", name, err)
		case !isPending(state):
			// The refusal and this state are two moments. A stop sent
			// during a start is refused, and the start can finish before
			// the state is read, so a settled state after one refusal
			// says only that it settled in between: ask once more
			// (issue 1216, DIVERGENCE 5.980).
			refusedSettled = true
			continue
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%q was still %s after %s, so it could not be stopped",
				name, stateName(state), settleTimeout)
		}
		time.Sleep(pollInterval)
	}
}

// dependentsInTheWay turns the manager's refusal to stop a service other
// running services need into one that names them.
//
// Stop does not stop them itself. A state asking for one service to be
// dead has said nothing about the services that depend on it, and taking
// them down because it was convenient is a decision about other services
// the state did not make; the manager's own message names none of them,
// so the operator would have to go and find out which they were.
//
// Best effort: naming them needs SERVICE_ENUMERATE_DEPENDENTS, which an
// account delegated only start and stop may not have, and then the
// manager's message is all there is.
func (m *manager) dependentsInTheWay(name string, err error) error {
	deps, derr := m.runningDependents(name)
	if derr != nil || len(deps) == 0 {
		return fmt.Errorf("stopping %q: %w", name, err)
	}
	return fmt.Errorf("stopping %q: %w (running: %s; stop those first, or restart %q, "+
		"which stops and starts them with it)", name, err, strings.Join(deps, ", "), name)
}

// runningDependents names the services that depend on name, directly or
// not, and are not stopped, in the order they can be stopped in.
//
// That order is the manager's: EnumDependentServices returns active
// dependents in the reverse of their start order, so stopping them in
// the order given never asks one to stop while something it is needed by
// still runs. TestLiveRestartRestartsRunningDependentsToo holds this with
// a chain of three, where the wrong order is refused.
func (m *manager) runningDependents(name string) ([]string, error) {
	h, err := m.openService(name, windows.SERVICE_ENUMERATE_DEPENDENTS)
	if err != nil {
		return nil, err
	}
	defer windows.CloseServiceHandle(h)

	var needed, count uint32
	err = windows.EnumDependentServices(h, windows.SERVICE_ACTIVE, nil, 0, &needed, &count)
	if err == nil || needed == 0 {
		return nil, nil
	}
	if err != windows.ERROR_MORE_DATA {
		return nil, fmt.Errorf("listing the services that depend on %q: %w", name, err)
	}
	buf := make([]byte, needed)
	err = windows.EnumDependentServices(h, windows.SERVICE_ACTIVE,
		(*windows.ENUM_SERVICE_STATUS)(unsafe.Pointer(&buf[0])), needed, &needed, &count)
	if err != nil {
		return nil, fmt.Errorf("listing the services that depend on %q: %w", name, err)
	}
	entries := unsafe.Slice((*windows.ENUM_SERVICE_STATUS)(unsafe.Pointer(&buf[0])), int(count))
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		out = append(out, windows.UTF16PtrToString(e.ServiceName))
	}
	return out, nil
}

// Restart stops a service and starts it again.
//
// Two operations rather than one, because the manager has no restart:
// the services console does the same thing. A service that was not
// running is started, which is what `service.running` with a watch
// expects of a restart.
//
// The services that depend on it and are running are stopped first and
// started again after it, which is also what the console's restart does.
// Without that the manager refuses the stop, and a watch on any service
// something depended on failed every time it fired (L24). Unlike Stop,
// this leaves the machine as it found it: every dependent that was
// running is running again, as a new process.
func Restart(name string) error {
	m, err := openManager()
	if err != nil {
		return err
	}
	defer m.close()

	// Not being able to list them -- a delegated account without
	// SERVICE_ENUMERATE_DEPENDENTS -- is not a reason to refuse: with no
	// running dependents the restart works, and with some the stop below
	// says so.
	deps, _ := m.runningDependents(name)
	for _, d := range deps {
		if err := m.stop(d); err != nil {
			return fmt.Errorf("restarting %q needs its dependent %q stopped first: %w", name, d, err)
		}
	}
	if err := m.stop(name); err != nil {
		return err
	}
	if err := Start(name); err != nil {
		return err
	}
	for i := len(deps) - 1; i >= 0; i-- {
		if err := Start(deps[i]); err != nil {
			return fmt.Errorf("restarted %q, but %q, which depends on it and was stopped "+
				"for the restart, did not start again: %w", name, deps[i], err)
		}
	}
	return nil
}

// sendStop, stateOf and settleTo are what stop asks the manager, as vars
// so that a test can make a start finish between a refused stop and the
// state read after it. No service can time itself to that window, because
// a refused stop is never delivered to it; a live test hits it by holding
// stateOf (issue 1216, DIVERGENCE 5.980.1).
var (
	sendStop = func(h windows.Handle) error {
		var status windows.SERVICE_STATUS
		return windows.ControlService(h, windows.SERVICE_CONTROL_STOP, &status)
	}
	stateOf  = currentState
	settleTo = settle
)

// currentState reads a service's state once.
func currentState(name string, h windows.Handle) (uint32, error) {
	var raw windows.SERVICE_STATUS_PROCESS
	var needed uint32
	err := windows.QueryServiceStatusEx(h, windows.SC_STATUS_PROCESS_INFO,
		(*byte)(unsafe.Pointer(&raw)), uint32(unsafe.Sizeof(raw)), &needed)
	if err != nil {
		return 0, fmt.Errorf("reading the status of %q: %w", name, err)
	}
	return raw.CurrentState, nil
}

// isPending reports whether a state is one the service is on its way out
// of.
func isPending(state uint32) bool {
	switch state {
	case windows.SERVICE_START_PENDING, windows.SERVICE_STOP_PENDING,
		windows.SERVICE_CONTINUE_PENDING, windows.SERVICE_PAUSE_PENDING:
		return true
	}
	return false
}

// settle waits for a service to reach a state.
func settle(name string, h windows.Handle, want uint32) error {
	deadline := time.Now().Add(settleTimeout)
	for {
		var raw windows.SERVICE_STATUS_PROCESS
		var needed uint32
		err := windows.QueryServiceStatusEx(h, windows.SC_STATUS_PROCESS_INFO,
			(*byte)(unsafe.Pointer(&raw)), uint32(unsafe.Sizeof(raw)), &needed)
		if err != nil {
			return fmt.Errorf("waiting for %q: %w", name, err)
		}
		if raw.CurrentState == want {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%q is %s after %s and has not reached %s",
				name, stateName(raw.CurrentState), settleTimeout, stateName(want))
		}
		// A service that has stopped while we waited for it to start is
		// not going to arrive, and its exit code is the reason.
		if want == windows.SERVICE_RUNNING && raw.CurrentState == windows.SERVICE_STOPPED {
			return fmt.Errorf("%q stopped instead of starting%s", name, exitReason(raw))
		}
		time.Sleep(pollInterval)
	}
}

// exitReason turns a stopped service's exit code into something an
// operator can act on.
func exitReason(raw windows.SERVICE_STATUS_PROCESS) string {
	if raw.ServiceSpecificExitCode != 0 {
		return fmt.Sprintf(" (its own exit code %d; the service's log says what that means)",
			raw.ServiceSpecificExitCode)
	}
	if raw.Win32ExitCode != 0 && raw.Win32ExitCode != 1077 {
		return fmt.Sprintf(" (exit code %d: %s)",
			raw.Win32ExitCode, windows.Errno(raw.Win32ExitCode).Error())
	}
	return ""
}

// SetStartType changes when a service starts.
func SetStartType(name, startType string) error {
	code, delayed, err := StartTypeCode(startType)
	if err != nil {
		return err
	}
	m, err := openManager()
	if err != nil {
		return err
	}
	defer m.close()

	h, err := m.openService(name, windows.SERVICE_CHANGE_CONFIG|windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return err
	}
	defer windows.CloseServiceHandle(h)

	err = windows.ChangeServiceConfig(h,
		windows.SERVICE_NO_CHANGE, code, windows.SERVICE_NO_CHANGE,
		nil, nil, nil, nil, nil, nil, nil)
	if err != nil {
		return fmt.Errorf("setting the start type of %q to %s: %w%s",
			name, startType, err, adminHint(err))
	}
	if code != windows.SERVICE_AUTO_START {
		return nil
	}
	// The delayed flag is a separate block, and it has to be written
	// even when clearing it: a service that was delayed and is now set
	// to plain automatic keeps the flag otherwise, and `auto` and
	// `auto_delayed` would then never converge on each other.
	info := windows.SERVICE_DELAYED_AUTO_START_INFO{}
	if delayed {
		info.IsDelayedAutoStartUp = 1
	}
	err = windows.ChangeServiceConfig2(h,
		windows.SERVICE_CONFIG_DELAYED_AUTO_START_INFO, (*byte)(unsafe.Pointer(&info)))
	if err != nil {
		return fmt.Errorf("setting the delayed start of %q: %w", name, err)
	}
	return nil
}

// List names every service the manager knows, sorted.
func List() ([]string, error) {
	statuses, err := ListStatus()
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(statuses))
	for _, s := range statuses {
		out = append(out, s.Name)
	}
	sort.Strings(out)
	return out, nil
}

// ListStatus enumerates every service with its state, which is one call
// rather than one call per service.
func ListStatus() ([]Status, error) {
	m, err := openManager()
	if err != nil {
		return nil, err
	}
	defer m.close()

	var needed, count, resume uint32
	err = windows.EnumServicesStatusEx(m.handle, windows.SC_ENUM_PROCESS_INFO,
		windows.SERVICE_WIN32, windows.SERVICE_STATE_ALL,
		nil, 0, &needed, &count, &resume, nil)
	if err != nil && err != windows.ERROR_MORE_DATA {
		return nil, fmt.Errorf("listing the services: %w", err)
	}
	if needed == 0 {
		return nil, nil
	}
	buf := make([]byte, needed)
	resume = 0
	err = windows.EnumServicesStatusEx(m.handle, windows.SC_ENUM_PROCESS_INFO,
		windows.SERVICE_WIN32, windows.SERVICE_STATE_ALL,
		&buf[0], needed, &needed, &count, &resume, nil)
	if err != nil {
		return nil, fmt.Errorf("listing the services: %w", err)
	}

	var out []Status
	entries := unsafe.Slice(
		(*windows.ENUM_SERVICE_STATUS_PROCESS)(unsafe.Pointer(&buf[0])), int(count))
	for _, e := range entries {
		out = append(out, Status{
			Name:        windows.UTF16PtrToString(e.ServiceName),
			DisplayName: windows.UTF16PtrToString(e.DisplayName),
			State:       stateName(e.ServiceStatusProcess.CurrentState),
			PID:         e.ServiceStatusProcess.ProcessId,
		})
	}
	return out, nil
}
