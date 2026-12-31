package builtin

import (
	"fmt"
	"path"
	"strings"
	"unicode"

	"github.com/halostat/halostat/internal/exec"
	"github.com/halostat/halostat/internal/signature"
	"github.com/halostat/halostat/internal/states"
	"github.com/halostat/halostat/internal/value"
)

// registerSysrc installs the sysrc module, which manages FreeBSD's
// /etc/rc.conf. SPEC section 15.2 lists it in the Core set.
//
// rc.conf is a shell fragment, and editing it with a pattern is how a
// FreeBSD host loses its network configuration. sysrc(8) parses and
// rewrites it correctly, including the quoting, so this module drives that
// rather than the file.
func registerSysrc(r *Registries) {
	r.Exec.Add(
		exec.Module{
			Sig: signature.Signature{
				Module: "sysrc", Function: "get",
				Doc: "Return an rc.conf setting, or an empty string when it is not set.",
				Params: []signature.Param{
					req("name", signature.String, "The setting."),
					opt("file", signature.Path, "", sysrcFileDoc),
				},
				TestMode:  signature.TestNotApplicable,
				Platforms: []string{"freebsd"},
				Section:   "15.2",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) {
				v, _, err := sysrcGet(c, states.Str(args, "name", ""), states.Str(args, "file", ""))
				return v, err
			},
		},
		exec.Module{
			Sig: signature.Signature{
				Module: "sysrc", Function: "show",
				Doc: "Return every rc.conf setting.",
				Params: []signature.Param{
					opt("file", signature.Path, "", sysrcFileDoc),
				},
				TestMode:  signature.TestNotApplicable,
				Platforms: []string{"freebsd"},
				Section:   "15.2",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) {
				argv, err := sysrcArgv(states.Str(args, "file", ""), "-a")
				if err != nil {
					return nil, err
				}
				res, err := c.Run(exec.Command{Argv: argv, IgnoreExitCode: true})
				if err != nil {
					return nil, err
				}
				out := value.NewMap(64)
				for _, line := range strings.Split(res.Stdout, "\n") {
					if k, v, ok := strings.Cut(line, ": "); ok {
						out.Set(strings.TrimSpace(k), strings.TrimSpace(v))
					}
				}
				return out, nil
			},
		},
		exec.Module{
			Sig: signature.Signature{
				Module: "sysrc", Function: "set",
				Doc: "Set an rc.conf setting.",
				Params: []signature.Param{
					req("name", signature.String, "The setting."),
					req("value", signature.String, "The value."),
					opt("file", signature.Path, "", sysrcFileDoc),
				},
				Mutates: true, TestMode: signature.TestReliable,
				Privileges: []string{"root"},
				Platforms:  []string{"freebsd"},
				Section:    "15.2",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) {
				name, val := states.Str(args, "name", ""), states.Str(args, "value", "")
				if err := sysrcValid(name, val); err != nil {
					return nil, err
				}
				if _, err := sysrcArgv(states.Str(args, "file", "")); err != nil {
					return nil, err
				}
				if c.Test {
					return val, nil
				}
				return val, sysrcSet(c, name, val, states.Str(args, "file", ""))
			},
		},
	)

	// Salt spells this one `managed`, and a FreeBSD tree written against
	// Salt says `sysrc.managed`. `present` is kept beside it because it
	// is the name every other state module in this build uses for the
	// same idea, and because the two are the same function.
	sysrcSetParams := func() []signature.Param {
		return []signature.Param{
			nameParam("The setting. Defaults to the state ID."),
			req("value", signature.String, "The value."),
			opt("file", signature.Path, "", sysrcFileDoc),
		}
	}
	sysrcSetSig := func(function, doc string) signature.Signature {
		return signature.Signature{
			Module: "sysrc", Function: function,
			Doc:        doc,
			Params:     sysrcSetParams(),
			Mutates:    true,
			TestMode:   signature.TestReliable,
			Privileges: []string{"root"},
			Platforms:  []string{"freebsd"},
			Section:    "15.5",
		}
	}

	r.States.Add(
		states.Module{
			Sig: sysrcSetSig("managed", "Ensure an rc.conf setting has a value. Salt's name for it."),
			Fn:  sysrcPresent,
		},
		states.Module{
			Sig: sysrcSetSig("present", "Ensure an rc.conf setting has a value."),
			Fn:  sysrcPresent,
		},
		states.Module{
			Sig: signature.Signature{
				Module: "sysrc", Function: "absent",
				Doc: "Ensure an rc.conf setting is not present.",
				Params: []signature.Param{
					nameParam("The setting. Defaults to the state ID."),
					opt("file", signature.Path, "", sysrcFileDoc),
				},
				Mutates:    true,
				TestMode:   signature.TestReliable,
				Privileges: []string{"root"},
				Platforms:  []string{"freebsd"},
				Section:    "15.5",
			},
			Fn: sysrcAbsent,
		},
	)
}

// sysrcFileDoc is the `file` parameter's documentation, shared by every
// function that takes one.
const sysrcFileDoc = "Another rc.conf or loader.conf, since sysrc runs the file it reads: " +
	"/etc/rc.conf, /etc/rc.conf.local, /boot/loader.conf, /boot/loader.conf.local, " +
	"or a file in /etc/rc.conf.d, /usr/local/etc/rc.conf.d or /boot/loader.conf.d."

// SysrcFiles and SysrcFileDirs are where `file` may point: the files
// FreeBSD keeps in sysrc's format, and the directories that hold more of
// them. Variables so a test can add a directory it owns.
var (
	SysrcFiles = []string{
		"/etc/rc.conf", "/etc/rc.conf.local",
		"/boot/loader.conf", "/boot/loader.conf.local",
	}
	SysrcFileDirs = []string{
		"/etc/rc.conf.d", "/usr/local/etc/rc.conf.d", "/boot/loader.conf.d",
	}
)

// sysrcArgv builds an argument vector, honouring an alternate file.
//
// **sysrc reads a file by sourcing it, as root, so `file` names code**
// (DIVERGENCE 5.851). On FreeBSD 15.1, a file that `nobody` wrote in /tmp
// holding `/usr/bin/id -u > /tmp/proof` left `0` in /tmp/proof when root
// ran `sysrc -f <it> -n foo`, what `sysrc.get` builds, and again for
// `sysrc -f <it> -a`, what `sysrc.show` builds. sysrc clears PATH and
// discards the output first, which stops nothing that names a command by
// its path. Both functions declare no privilege, so a read-only grant ran
// any file it could name, and any account that can write one, as root.
//
// So `file` is one of the files FreeBSD keeps in this format, or a file
// directly inside one of their `.d` directories, all of them root's. The
// path must already be clean and absolute: `..` and `//` are refused
// rather than resolved, so that the path checked is the path sysrc opens.
// Every function goes through here, so none of them can be pointed
// anywhere else.
func sysrcArgv(file string, rest ...string) ([]string, error) {
	argv := []string{"sysrc"}
	if file != "" {
		if err := sysrcFileAllowed(file); err != nil {
			return nil, err
		}
		argv = append(argv, "-f", file)
	}
	return append(argv, rest...), nil
}

// sysrcFileAllowed uses path, not path/filepath: these are FreeBSD's
// paths, and filepath on Windows -- where the unit tests run too -- calls
// /etc/rc.conf relative and cleans it into backslashes.
func sysrcFileAllowed(file string) error {
	if path.IsAbs(file) && path.Clean(file) == file {
		for _, f := range SysrcFiles {
			if file == f {
				return nil
			}
		}
		dir, base := path.Split(file)
		for _, d := range SysrcFileDirs {
			if path.Clean(dir) == d && base != "" && !strings.HasPrefix(base, ".") {
				return nil
			}
		}
	}
	return fmt.Errorf("%q is not an rc.conf or loader.conf file: sysrc reads a file by running it as root, "+
		"so `file` must be one of %s, or a file in %s", file,
		strings.Join(SysrcFiles, ", "), strings.Join(SysrcFileDirs, ", "))
}

// sysrcGet returns the setting's value and whether it is set at all.
//
// **The name is checked here, because a read is not a read to sysrc
// unless the name is a name** (DIVERGENCE 5.850). sysrc takes any operand
// holding `=` as an assignment, `-n` or not: on FreeBSD 15.1, `sysrc -f F
// -n 'foo=$(id -u)'` -- what `sysrc.get` built for that name -- exited 0
// and wrote `foo="$(id -u)"` into F, unescaped. sysrc reads by sourcing
// the file, so that line runs as root at the next sysrc read on the node,
// not only at boot. `sysrc.get` declares no privilege and no mutation,
// and `sysrc.absent` reads before it looks at test mode, so either let a
// read-only or test-mode grant write rc.conf. A leading `-` is an option
// instead (`-a` listed every setting). sysrcValid has refused both on
// the write path since issue 321; this puts the name half of it on every
// path that hands a name to sysrc.
func sysrcGet(c *exec.Context, name, file string) (string, bool, error) {
	if !isShellName(name) {
		return "", false, sysrcNameError(name)
	}
	argv, err := sysrcArgv(file, "-n", name)
	if err != nil {
		return "", false, err
	}
	res, err := c.Run(exec.Command{
		Argv:           argv,
		IgnoreExitCode: true,
	})
	if err != nil {
		return "", false, err
	}
	if res.Code != 0 {
		// Only sysrc's own "unknown variable" means unset. Any non-zero
		// exit used to, and on beastie (FreeBSD 15.1) an rc.conf with a
		// syntax error answers every read with exit 1 and "Syntax error:
		// Unterminated quoted string" -- a variable the file does set
		// included -- so sysrc.get said unset and sysrc.absent said
		// already absent with the line still there (issue 321, section
		// 5). A file that does not exist answers "unknown variable" too,
		// which is right: nothing in it is set.
		msg := strings.TrimSpace(res.Stderr)
		if strings.Contains(msg, "unknown variable") {
			return "", false, nil
		}
		return "", false, fmt.Errorf("sysrc could not read %s: %s", name, firstLine(msg))
	}
	return strings.TrimRight(res.Stdout, "\n"), true, nil
}

func sysrcSet(c *exec.Context, name, val, file string) error {
	if err := sysrcValid(name, val); err != nil {
		return err
	}
	argv, err := sysrcArgv(file, name+"="+val)
	if err != nil {
		return err
	}
	_, err = c.Run(exec.Command{Argv: argv})
	return err
}

// sysrcValid refuses a setting that sysrc would write as code.
//
// **rc.conf is a shell script, sourced as root at every boot, and sysrc
// does not escape what it writes into it** (issue 321, M-45). Measured on
// beastie (FreeBSD 15.1) against a scratch file: `sysrc 'bar=x"; echo
// pwned; "'` wrote `bar="x"; echo pwned; ""` and sourcing it printed
// "pwned"; `baz=$(id)` ran id; a newline in a value put a second line in
// the file. So a value holding `"`, `$`, a backquote, a backslash or a
// control character is refused rather than handed over, and so is a name
// that is not a shell variable's, which a leading `-` would make an
// option to sysrc. Values a tree writes into rc.conf -- YES, NO, flags,
// addresses, paths -- need none of these.
func sysrcValid(name, val string) error {
	if !isShellName(name) {
		return sysrcNameError(name)
	}
	if strings.ContainsAny(val, "\"$`\\") || strings.IndexFunc(val, unicode.IsControl) >= 0 {
		return fmt.Errorf("the value for %s holds a quote, `$`, a backquote, a backslash or a control character; "+
			"rc.conf is sourced as root at boot and sysrc does not escape it, so it would run as code", name)
	}
	return nil
}

func sysrcNameError(name string) error {
	return fmt.Errorf("%q is not an rc.conf setting name: rc.conf variables are shell names", name)
}

func sysrcPresent(c *exec.Context, args *value.Map) (states.Result, error) {
	name := states.Str(args, "name", "")
	want := states.Str(args, "value", "")
	file := states.Str(args, "file", "")
	if name == "" {
		return states.False("This state needs an rc.conf setting name."), nil
	}
	if err := sysrcValid(name, want); err != nil {
		return states.False(err.Error()), nil
	}
	if c.Which("sysrc") == "" {
		return states.False("Sysrc was not found on this node; the sysrc module manages FreeBSD's rc.conf."), nil
	}

	current, set, err := sysrcGet(c, name, file)
	if err != nil {
		return states.False(fmt.Sprintf("%s could not be read: %v", name, err)), nil
	}
	if set && current == want {
		return states.True(fmt.Sprintf("%s is already %s in rc.conf.", name, want)), nil
	}

	var old any
	if set {
		old = current
	}
	changes := value.MapOf(name, states.Change(old, want))
	if c.Test {
		return states.WouldChange(fmt.Sprintf("%s would be set to %s in rc.conf.", name, want), changes), nil
	}
	if err := sysrcSet(c, name, want, file); err != nil {
		return states.False(fmt.Sprintf("%s could not be set: %v", name, err)), nil
	}
	return states.Changed(fmt.Sprintf("%s was set to %s in rc.conf.", name, want), changes), nil
}

func sysrcAbsent(c *exec.Context, args *value.Map) (states.Result, error) {
	name := states.Str(args, "name", "")
	file := states.Str(args, "file", "")
	if c.Which("sysrc") == "" {
		return states.False("Sysrc was not found on this node; the sysrc module manages FreeBSD's rc.conf."), nil
	}

	current, set, err := sysrcGet(c, name, file)
	if err != nil {
		return states.False(fmt.Sprintf("%s could not be read: %v", name, err)), nil
	}
	if !set {
		return states.True(fmt.Sprintf("%s is already absent from rc.conf.", name)), nil
	}
	changes := value.MapOf(name, states.Change(current, nil))
	if c.Test {
		return states.WouldChange(fmt.Sprintf("%s would be removed from rc.conf.", name), changes), nil
	}
	// sysrcGet refused a name that is not a shell name already; this is
	// the same check where `-x` takes it, because `sysrc -x a=b` removed
	// `a` on FreeBSD 15.1, a different setting from the one named.
	if !isShellName(name) {
		return states.False(sysrcNameError(name).Error()), nil
	}
	argv, err := sysrcArgv(file, "-x", name)
	if err != nil {
		return states.False(err.Error()), nil
	}
	if _, err := c.Run(exec.Command{Argv: argv}); err != nil {
		return states.False(fmt.Sprintf("%s could not be removed: %v", name, err)), nil
	}
	return states.Changed(fmt.Sprintf("%s was removed from rc.conf.", name), changes), nil
}
