package builtin

import (
	"fmt"
	"os"
	"runtime"
	"strings"
	"unicode"

	"github.com/halostat/halostat/internal/exec"
	"github.com/halostat/halostat/internal/signature"
	"github.com/halostat/halostat/internal/states"
	"github.com/halostat/halostat/internal/value"
)

// SysctlConfPath is where a persisted sysctl setting is written. It is a
// variable so a test can point it somewhere harmless.
var SysctlConfPath = sysctlConfFor(runtime.GOOS)

// sysctlConfFor is the path for a named platform rather than for the
// running one.
//
// Taking the platform as an argument is what makes it checkable from
// anywhere, which a bare `if runtime.GOOS == "linux"` is not: the branch
// nobody is running is the branch nobody can assert. internal/config
// already works this way — `RootFor`, `VarPathFor`, `RunPathFor` — and
// it does because a Windows path layout that was never checked from
// another host put a node's configuration and enrollment key in
// `\etc\halostat` off the root of whichever drive it started in.
//
// Linux has a drop-in directory and the rest do not. Writing into
// /etc/sysctl.conf on a systemd node works but puts an estate's setting
// in the file the distribution also edits, which is the file an upgrade
// argues with.
func sysctlConfFor(goos string) string {
	if goos == "linux" {
		return "/etc/sysctl.d/99-halostat.conf"
	}
	return "/etc/sysctl.conf"
}

// registerSysctl installs the sysctl module.
//
// A sysctl has two states that a configuration management system has to
// keep straight: the value the kernel is running with now, and the value
// it will come up with after a reboot. `sysctl.present` manages both,
// which is the only setting that is actually durable.
func registerSysctl(r *Registries) {
	r.Exec.Add(
		exec.Module{
			Sig: signature.Signature{
				Module: "sysctl", Function: "get",
				Doc:      "Return a kernel parameter's running value.",
				Params:   []signature.Param{req("name", signature.String, "The parameter.")},
				TestMode: signature.TestNotApplicable,
				Section:  "15.2",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) {
				return sysctlGet(c, states.Str(args, "name", ""))
			},
		},
		exec.Module{
			Sig: signature.Signature{
				Module: "sysctl", Function: "show",
				Doc:      "Return every kernel parameter and its running value.",
				TestMode: signature.TestNotApplicable,
				Section:  "15.2",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) {
				res, err := c.Run(exec.Command{Argv: []string{"sysctl", "-a"}, IgnoreExitCode: true})
				if err != nil {
					return nil, err
				}
				out := value.NewMap(512)
				for _, line := range strings.Split(res.Stdout, "\n") {
					// Linux writes `key = value`, the BSDs write `key: value`.
					if k, v, ok := strings.Cut(line, ": "); ok {
						out.Set(strings.TrimSpace(k), strings.TrimSpace(v))
						continue
					}
					if k, v, ok := strings.Cut(line, " = "); ok {
						out.Set(strings.TrimSpace(k), strings.TrimSpace(v))
					}
				}
				return out, nil
			},
		},
		exec.Module{
			Sig: signature.Signature{
				Module: "sysctl", Function: "assign",
				Doc: "Set a kernel parameter's running value, without persisting it.",
				Params: []signature.Param{
					req("name", signature.String, "The parameter."),
					req("value", signature.String, "The value."),
				},
				Mutates: true, TestMode: signature.TestReliable,
				Privileges: []string{"root"},
				Section:    "15.2",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) {
				name, val := states.Str(args, "name", ""), states.Str(args, "value", "")
				if c.Test {
					return val, nil
				}
				if err := sysctlAssign(c, name, val); err != nil {
					return nil, err
				}
				return val, nil
			},
		},
	)

	r.States.Add(states.Module{
		Sig: signature.Signature{
			Module: "sysctl", Function: "present",
			Doc: "Ensure a kernel parameter has a value now and after a reboot.",
			Params: []signature.Param{
				nameParam("The parameter. Defaults to the state ID."),
				req("value", signature.String, "The value."),
				opt("config", signature.Path, "", "Where to persist it; defaults to the platform's sysctl configuration."),
			},
			Mutates:    true,
			TestMode:   signature.TestReliable,
			Privileges: []string{"root"},
			Section:    "15.5",
		},
		Fn: sysctlPresent,
	})
}

// sysctlGet reads one parameter's running value.
//
// The name is checked here rather than in the callers, because this is
// the one place it becomes an operand of sysctl(8), and that operand is
// not only a name. Both sysctls read `key=value` as an assignment with
// `-n` beside it and no `-w`: procps-ng 3.3.17 set net.ipv4.ip_forward
// for `sysctl -n net.ipv4.ip_forward=1`, and FreeBSD 15.1 tried to set
// kern.ipc.somaxconn for `sysctl -n kern.ipc.somaxconn=1023`.
// `sysctl.get` is a read that declares no privilege and no mutation, so
// a role granted only it could set kernel.core_pattern as root
// (DIVERGENCE 5.849). A leading `-` is the other way out of the operand:
// both took `-a` as the flag and printed every parameter. Both also
// accept `--`, but that would still hand sysctl a name holding `=`, so
// the name is refused instead.
func sysctlGet(c *exec.Context, name string) (string, error) {
	if err := sysctlName(name); err != nil {
		return "", err
	}
	res, err := c.Run(exec.Command{Argv: []string{"sysctl", "-n", name}, IgnoreExitCode: true})
	if err != nil {
		return "", err
	}
	if res.Code != 0 {
		return "", fmt.Errorf("sysctl %s: %s", name, firstLine(res.Stderr))
	}
	return strings.TrimSpace(res.Stdout), nil
}

func sysctlAssign(c *exec.Context, name, val string) error {
	// The name is half of a `name=value` operand, so a name holding `=`
	// sets a different parameter from the one the call names, and one
	// beginning with `-` is read as a flag.
	if err := sysctlName(name); err != nil {
		return err
	}
	// Both spellings exist: BSD sysctl takes `name=value`, Linux's takes
	// `-w name=value`. The BSD form works on Linux too.
	_, err := c.Run(exec.Command{Argv: []string{"sysctl", "-w", name + "=" + val}})
	if err == nil {
		return nil
	}
	_, err = c.Run(exec.Command{Argv: []string{"sysctl", name + "=" + val}})
	return err
}

func sysctlPresent(c *exec.Context, args *value.Map) (states.Result, error) {
	name := states.Str(args, "name", "")
	want := states.Str(args, "value", "")
	confPath := states.Str(args, "config", "")
	if confPath == "" {
		confPath = SysctlConfPath
	}
	if name == "" || want == "" {
		return states.False("This state needs a parameter name and a value."), nil
	}
	if err := sysctlValid(name, want); err != nil {
		return states.False(err.Error()), nil
	}

	running, runErr := sysctlGet(c, name)
	// A parameter the kernel does not have is a state that cannot
	// succeed, and saying so beats writing a configuration line that will
	// never take effect.
	if runErr != nil {
		return states.False(fmt.Sprintf(
			"The kernel has no parameter %s on this node: %v", name, runErr)), nil
	}

	persisted, confText := sysctlConfValue(confPath, name)
	runningDiffers := normaliseSysctl(running) != normaliseSysctl(want)
	persistedDiffers := normaliseSysctl(persisted) != normaliseSysctl(want)

	if !runningDiffers && !persistedDiffers {
		return states.True(fmt.Sprintf(
			"%s is already %s, now and after a reboot.", name, want)), nil
	}

	changes := value.NewMap(2)
	if runningDiffers {
		changes.Set(name, states.Change(running, want))
	}
	if persistedDiffers {
		changes.Set("config", states.Change(persisted, want))
	}

	describe := func() string {
		switch {
		case runningDiffers && persistedDiffers:
			return fmt.Sprintf("%s was set to %s and persisted in %s.", name, want, confPath)
		case runningDiffers:
			return fmt.Sprintf("%s was set to %s; %s already had it.", name, want, confPath)
		default:
			return fmt.Sprintf("%s was already %s; it is now persisted in %s.", name, want, confPath)
		}
	}
	if c.Test {
		return states.WouldChange(strings.Replace(describe(), " was ", " would be ", 1), changes), nil
	}

	if runningDiffers {
		if err := sysctlAssign(c, name, want); err != nil {
			return states.False(fmt.Sprintf("%s could not be set: %v", name, err)), nil
		}
	}
	if persistedDiffers {
		if err := writeSysctlConf(confPath, confText, name, want); err != nil {
			return states.False(fmt.Sprintf("%s could not be persisted in %s: %v", name, confPath, err)), nil
		}
	}
	return states.Changed(describe(), changes), nil
}

// normaliseSysctl collapses the whitespace a kernel uses between the
// fields of a multi-value parameter, so that "1 2 3" and "1\t2\t3" are the
// same value rather than a change reported on every run.
func normaliseSysctl(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

// sysctlConfValue reads the persisted value and returns the file's text.
func sysctlConfValue(path, name string) (string, string) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", ""
	}
	text := string(b)
	for _, line := range strings.Split(text, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			continue
		}
		k, v, ok := strings.Cut(trimmed, "=")
		if !ok || strings.TrimSpace(k) != name {
			continue
		}
		return strings.TrimSpace(v), text
	}
	return "", text
}

// sysctlValid refuses a name or a value that would not stay one line.
//
// The name and the value become a `name=value` line of a file the kernel
// is configured from at boot, and a newline in either started another
// line: `vm.swappiness` with a value of `10` and a newline and
// `kernel.modules_disabled=1` set two keys (issue 321, M-45). A name is a
// sysctl key's characters, and a value may hold spaces -- several keys
// take a list -- and no control character. The state checks before it
// sets the running value, so a refusal changes nothing at all.
func sysctlValid(name, want string) error {
	if err := sysctlName(name); err != nil {
		return err
	}
	if strings.IndexFunc(want, unicode.IsControl) >= 0 {
		return fmt.Errorf("the value for %s holds a newline or another control character, which would start another line of the sysctl configuration", name)
	}
	return nil
}

// sysctlName refuses anything that is not a sysctl key: a key's
// characters only, so no `=`, no space and no control character, and no
// leading `-`, which sysctl(8) would read as a flag. See sysctlGet for
// what each of those did on a real sysctl.
func sysctlName(name string) error {
	if name == "" || name[0] == '-' || strings.IndexFunc(name, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("._-/*", r))
	}) >= 0 {
		return fmt.Errorf("%q is not a sysctl name", name)
	}
	return nil
}

// writeSysctlConf rewrites the setting in place, or appends it.
func writeSysctlConf(path, text, name, want string) error {
	if err := sysctlValid(name, want); err != nil {
		return err
	}
	lines := strings.Split(strings.TrimRight(text, "\n"), "\n")
	if text == "" {
		lines = nil
	}
	replaced := false
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			continue
		}
		if k, _, ok := strings.Cut(trimmed, "="); ok && strings.TrimSpace(k) == name {
			lines[i] = name + "=" + want
			replaced = true
			break
		}
	}
	if !replaced {
		lines = append(lines, name+"="+want)
	}
	if err := os.MkdirAll(dirOf(path), 0o755); err != nil {
		return err
	}
	return writeConfigFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o644)
}
