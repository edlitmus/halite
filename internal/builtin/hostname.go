package builtin

import (
	"fmt"
	"net"
	"os"
	"runtime"
	"strings"

	"github.com/halostat/halostat/internal/exec"
	"github.com/halostat/halostat/internal/signature"
	"github.com/halostat/halostat/internal/states"
	"github.com/halostat/halostat/internal/value"
)

// EtcHostnamePath is where Linux and most others keep the persistent
// name, as a variable so a test can point it somewhere harmless.
var EtcHostnamePath = "/etc/hostname"

// registerHostname installs the hostname module of SPEC sections 15.2
// and 15.5.
//
// A hostname has the same two states a sysctl has — the running one and
// the one that survives a reboot — and the same reason to manage both at
// once. A node whose running name and configured name disagree is a node
// that renames itself at the least convenient moment, and it is common:
// `hostname foo` alone lasts until the next boot, and editing
// /etc/hostname alone does nothing until then.
//
// Reading works everywhere. Setting is unix only and declared so, for
// the reason `mount` is: Windows renames a machine through the Win32
// SetComputerNameEx call and the new name does not take effect until a
// reboot, so the running name and the pending name differ by design
// until then. A state that set it would report a change on every run
// until somebody rebooted, which is the failure `win_registry` is
// already an open question about (SPEC 33, and this plan's section 6).
// Rather than ship that shape twice, this refuses on Windows by name and
// the question gets answered once.
func registerHostname(r *Registries) {
	r.Exec.Add(
		exec.Module{
			Sig: signature.Signature{
				Module: "hostname", Function: "get_hostname",
				Doc:      "Return this node's running hostname, without its domain.",
				TestMode: signature.TestNotApplicable,
				Section:  "15.2",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) {
				return runningHostname()
			},
		},
		exec.Module{
			Sig: signature.Signature{
				Module: "hostname", Function: "get_fqdn",
				Doc:      "Return this node's fully qualified domain name, or its hostname if it resolves to nothing longer.",
				TestMode: signature.TestNotApplicable,
				Section:  "15.2",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) {
				return fqdn()
			},
		},
		exec.Module{
			Sig: signature.Signature{
				Module: "hostname", Function: "get_persistent",
				Doc:       "Return the hostname this node will have after a reboot, which is not always the one it has now.",
				TestMode:  signature.TestNotApplicable,
				Platforms: unixOnly,
				Section:   "15.2",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) {
				name, _, err := persistentHostname(c)
				if err != nil {
					return nil, err
				}
				return name, nil
			},
		},
		exec.Module{
			Sig: signature.Signature{
				Module: "hostname", Function: "set_hostname",
				Doc: "Set this node's hostname, both running and persistent.",
				Params: []signature.Param{
					req("hostname", signature.String, "The name to set."),
				},
				Mutates: true, TestMode: signature.TestReliable,
				Privileges: []string{"root"},
				Platforms:  unixOnly,
				Section:    "15.2",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) {
				want := strings.TrimSpace(states.Str(args, "hostname", ""))
				if err := validHostname(want); err != nil {
					return nil, err
				}
				if c.Test {
					return want, nil
				}
				if err := setHostname(c, want); err != nil {
					return nil, err
				}
				return want, nil
			},
		},
	)

	r.States.Add(states.Module{
		Sig: signature.Signature{
			Module: "hostname", Function: "system",
			Doc: "Ensure this node's hostname is the one named, now and after a reboot.",
			Params: []signature.Param{
				nameParam("The hostname. Defaults to the state ID."),
			},
			Mutates:    true,
			TestMode:   signature.TestReliable,
			Privileges: []string{"root"},
			Platforms:  unixOnly,
			Section:    "15.5",
		},
		Fn: hostnameSystem,
	})
}

// hostnameSystem converges both halves of the name.
//
// Both are reported separately in the change set, because "the running
// name was already right and the file was not" is the case an operator
// most needs to see: it is the node that was renamed by hand and would
// have gone back on the next boot.
func hostnameSystem(c *exec.Context, args *value.Map) (states.Result, error) {
	want := strings.TrimSpace(states.Str(args, "name", ""))
	if err := validHostname(want); err != nil {
		return states.False(fmt.Sprintf("%v", err)), nil
	}

	running, err := runningHostname()
	if err != nil {
		return states.False(fmt.Sprintf("This node's hostname could not be read: %v", err)), nil
	}
	persistent, where, err := persistentHostname(c)
	if err != nil {
		return states.False(fmt.Sprintf("This node's persistent hostname could not be read: %v", err)), nil
	}

	// Both halves are what the node has, and `want` is what was asked
	// for, and sameHostname is not symmetric (DIVERGENCE 5.317): a node
	// that has `web1.example` satisfies a state asking for `web1`, and a
	// node that has `web1` does not satisfy one asking for
	// `web1.example`. `hostname` returns whatever was set, which on a
	// node configured with a fully qualified name is the whole thing, so
	// a state naming the short form does not fight one that named the
	// long one -- but a state naming the long one is asking for the
	// domain, and a node without it has not got what it asked for.
	runningMatches := sameHostname(running, want)
	persistentMatches := sameHostname(persistent, want)
	if runningMatches && persistentMatches {
		return states.True(fmt.Sprintf("The hostname is already %s, in %s and running.", want, where)), nil
	}

	changes := value.NewMap(2)
	if !runningMatches {
		changes.Set("running", states.Change(running, want))
	}
	if !persistentMatches {
		changes.Set(where, states.Change(persistent, want))
	}

	what := describeHostnameChange(runningMatches, persistentMatches, where)
	if c.Test {
		return states.WouldChange(fmt.Sprintf("The hostname would be set to %s (%s).", want, what), changes), nil
	}
	if err := setHostname(c, want); err != nil {
		return states.False(fmt.Sprintf("The hostname could not be set to %s: %v", want, err)), nil
	}
	return states.Changed(fmt.Sprintf("The hostname was set to %s (%s).", want, what), changes), nil
}

func describeHostnameChange(runningOK, persistentOK bool, where string) string {
	switch {
	case runningOK:
		return "the running name was already right; " + where + " was not"
	case persistentOK:
		return where + " was already right; the running name was not"
	}
	return "running and " + where
}

// osHostname is os.Hostname, as a variable so a test can say what the
// kernel answers without renaming the machine it runs on.
var osHostname = os.Hostname

// runningHostname is the name the kernel answers with.
func runningHostname() (string, error) {
	name, err := osHostname()
	if err != nil {
		return "", err
	}
	return name, nil
}

// fqdn resolves the running name to a fully qualified one.
//
// Best effort by design: a node with no reverse record, or none that
// resolves, has no fully qualified name to report and its short name is
// the honest answer rather than a fabricated one.
func fqdn() (string, error) {
	host, err := runningHostname()
	if err != nil {
		return "", err
	}
	addrs, err := net.LookupHost(host)
	if err != nil || len(addrs) == 0 {
		return host, nil
	}
	for _, addr := range addrs {
		names, err := net.LookupAddr(addr)
		if err != nil {
			continue
		}
		for _, n := range names {
			n = strings.TrimSuffix(n, ".")
			if strings.Contains(n, ".") {
				return n, nil
			}
		}
	}
	return host, nil
}

// persistentHostname reads the name that survives a reboot, and says
// which file it came from.
//
// FreeBSD keeps it in rc.conf and has `sysrc` to read it, which this
// build already shells out to for `sysrc.get`. macOS keeps it in
// SystemConfiguration's `HostName` preference, read by `scutil`.
// Everything else keeps it in /etc/hostname.
func persistentHostname(c *exec.Context) (name, where string, err error) {
	if runtime.GOOS == "darwin" {
		return darwinPersistentHostname(c)
	}
	if runtime.GOOS == "freebsd" {
		// Unset is not an error: a node that has never had one configured
		// has an empty persistent name, and that is the difference the
		// state exists to close. An rc.conf sysrc cannot read is one, and
		// sysrcGet tells the two apart, where any non-zero exit used to
		// read as unset (issue 321, section 5).
		v, _, err := sysrcGet(c, "hostname", "")
		if err != nil {
			return "", "rc.conf", err
		}
		return strings.TrimSpace(v), "rc.conf", nil
	}

	body, err := os.ReadFile(EtcHostnamePath)
	if err != nil {
		if os.IsNotExist(err) {
			return "", EtcHostnamePath, nil
		}
		return "", EtcHostnamePath, err
	}
	// The file is one line. A comment is not part of the name, and a
	// trailing newline is not either.
	for _, line := range strings.Split(string(body), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		return line, EtcHostnamePath, nil
	}
	return "", EtcHostnamePath, nil
}

// setHostname sets both halves.
//
// The running name goes first on the systemd path because hostnamectl
// does both together and there is nothing left to do; elsewhere the file
// is written and then the running name set, so that a failure between
// the two leaves the node with the name it will boot with rather than
// one it will lose.
func setHostname(c *exec.Context, want string) error {
	if runtime.GOOS == "darwin" {
		return darwinSetHostname(c, want)
	}
	if runtime.GOOS == "freebsd" {
		if _, err := c.Run(exec.Command{Argv: []string{"sysrc", "hostname=" + want}}); err != nil {
			return err
		}
		_, err := c.Run(exec.Command{Argv: []string{"hostname", want}})
		return err
	}

	// systemd's tool writes /etc/hostname, sets the running name, and
	// tells the rest of the system, and it is the only supported way to
	// do it where it is running: a file written behind its back is
	// reverted by the next `hostnamectl` call.
	if c.Which("hostnamectl") != "" {
		res, err := c.Run(exec.Command{
			Argv:           []string{"hostnamectl", "set-hostname", want},
			IgnoreExitCode: true,
		})
		if err != nil {
			return err
		}
		if res.Code == 0 {
			return nil
		}
		// hostnamectl fails inside a container with no systemd running,
		// where writing the file and calling hostname(1) is both
		// possible and correct. Falling through rather than failing is
		// what makes this work in the places an estate actually builds
		// images.
	}

	if err := writeConfigFile(EtcHostnamePath, []byte(want+"\n"), 0o644); err != nil {
		return fmt.Errorf("%s could not be written: %w", EtcHostnamePath, err)
	}
	if _, err := c.Run(exec.Command{Argv: []string{"hostname", want}}); err != nil {
		return err
	}
	return nil
}

// scutilHostName is where macOS keeps the name hostname(1) and
// gethostname(3) come back with: SystemConfiguration's `HostName`
// preference, per scutil(8). It is one of three names a Mac keeps --
// `LocalHostName` is the Bonjour name and `ComputerName` the one the
// Sharing pane shows -- and the only one this module means by
// "hostname", which is also what Salt's `network.mod_hostname` sets on a
// Mac. The other two are left alone.
const scutilHostName = "scutil HostName"

// darwinPersistentHostname reads the preference.
//
// Until this existed a Mac took the /etc/hostname path, and macOS has no
// such file: the reader said the persistent name was empty, the writer
// created the file, and the next read agreed with the write, so the
// state converged on a file nothing on a Mac reads while the name the
// machine boots with was never touched. The `macos` leg showed it
// (DIVERGENCE 5.132): after `set_hostname`, `scutil --get HostName`
// still held the runner's own name.
//
// A non-zero exit is taken as unset, which is what the FreeBSD branch
// does with `sysrc` for the same reason: an empty persistent name is the
// difference the state closes. What `scutil` prints for an unset
// preference has not been captured -- every Mac this has run on had one.
func darwinPersistentHostname(c *exec.Context) (string, string, error) {
	res, err := c.Run(exec.Command{
		Argv:           []string{"scutil", "--get", "HostName"},
		IgnoreExitCode: true,
	})
	if err != nil {
		return "", scutilHostName, err
	}
	if res.Code != 0 {
		return "", scutilHostName, nil
	}
	return strings.TrimSpace(res.Stdout), scutilHostName, nil
}

// darwinSetHostname writes the preference and then the running name, in
// the order the FreeBSD branch does and for its reason: a failure
// between the two leaves the node with the name it will boot with. The
// running name is set with hostname(1) rather than left to configd,
// because whether configd applies a `HostName` change to the kernel, and
// how soon, is not something this has measured -- and the timezone
// branch found `systemsetup` reporting success before its change existed
// (DIVERGENCE 5.131).
//
// The preference is read back after it is written, because `scutil`'s
// exit status on a refused write is not something anybody here has
// seen, and a write that silently did nothing is the defect this branch
// replaces.
func darwinSetHostname(c *exec.Context, want string) error {
	res, err := c.Run(exec.Command{
		Argv:           []string{"scutil", "--set", "HostName", want},
		IgnoreExitCode: true,
	})
	if err != nil {
		return err
	}
	if res.Code != 0 {
		return fmt.Errorf("scutil --set HostName %s exited %d: %s",
			want, res.Code, firstLine(strings.TrimSpace(res.Stderr+res.Stdout)))
	}
	got, _, err := darwinPersistentHostname(c)
	if err != nil {
		return err
	}
	if got != want {
		return fmt.Errorf("scutil --set HostName %s exited 0 and HostName is %q: %s",
			want, got, firstLine(strings.TrimSpace(res.Stderr+res.Stdout)))
	}
	_, err = c.Run(exec.Command{Argv: []string{"hostname", want}})
	return err
}

// sameHostname says whether a node that has the name `have` -- running,
// or configured to boot with -- already has the name `want` a state
// asked for.
//
// Case-insensitively, because DNS is. And on the short form **only in
// one direction**: `have` may carry a domain that `want` leaves off. A
// node configured as `web1.example` satisfies a state naming `web1`,
// because that state did not ask for a domain and rewriting the node to
// drop one every run would be worse than doing nothing. The reverse is
// not the same: a state naming `web1.example` on a node that has `web1`
// is asking for the domain, and treating the two as equal made that
// state report converged and change nothing -- on FreeBSD's rc.conf, on
// /etc/hostname and on scutil's HostName alike (DIVERGENCE 5.317).
//
// Two different domains are two different names, in both directions:
// matching them would leave the state unable to move a node between
// them.
func sameHostname(have, want string) bool {
	if have == "" || want == "" {
		return have == want
	}
	if strings.EqualFold(have, want) {
		return true
	}
	return !strings.Contains(want, ".") && strings.EqualFold(shortHostname(have), want)
}

func shortHostname(name string) string {
	if i := strings.Index(name, "."); i > 0 {
		return name[:i]
	}
	return name
}

// validHostname refuses what the resolver and the kernel will refuse,
// before anything is written.
//
// A hostname that setting fails on halfway leaves a node with one name
// in a file and another in the kernel, which is the state this module
// exists to prevent rather than to create.
func validHostname(name string) error {
	if name == "" {
		return fmt.Errorf("this needs a hostname")
	}
	if len(name) > 253 {
		return fmt.Errorf("%q is %d characters; a hostname is at most 253", name, len(name))
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" {
			return fmt.Errorf("%q has an empty label", name)
		}
		if len(label) > 63 {
			return fmt.Errorf("%q has a label of %d characters; the limit is 63", name, len(label))
		}
		if strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return fmt.Errorf("%q has a label that starts or ends with a hyphen", name)
		}
		for _, r := range label {
			switch {
			case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z',
				r >= '0' && r <= '9', r == '-':
			default:
				return fmt.Errorf("%q contains %q, which a hostname may not", name, r)
			}
		}
	}
	return nil
}
