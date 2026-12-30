//go:build !windows

package exec

import (
	"os"
	"os/exec"
)

// defaultPath is the search path a spawned process gets when nothing else
// says what it should be.
//
// SPEC 25.4 asks for an explicit PATH, and a process started by a service
// manager inherits whatever that manager happened to set — which differs
// between rc.d, systemd, and an operator's shell. The `exec_path` setting
// makes it explicit; this is the last resort when neither it nor the
// environment names one.
func defaultPath() string {
	return "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
}

// shellCommand is how a Shell command is handed to an interpreter.
//
// `shell` names it when the caller asked for a particular one -- Salt's
// `shell: /bin/bash` -- and /bin/sh is the default, because a shell line
// written for one shell is not the same program under another.
func shellCommand(script, shell string) []string {
	if shell == "" {
		shell = "/bin/sh"
	}
	return []string{shell, "-c", script}
}

// cleanEnv is the environment a spawned process receives unless a module
// says otherwise: no hub credentials, no pillar values, and an explicit
// PATH. SPEC section 25.4.
func cleanEnv() []string {
	path := os.Getenv("PATH")
	if path == "" {
		path = defaultPath()
	}
	return []string{
		"PATH=" + path,
		"LC_ALL=C",
		"LANG=C",
		"HALOSTAT=1",
	}
}

// applyShellCmdLine is a Windows-only correction for cmd.exe's quoting;
// a POSIX shell's argv is passed to execve untouched, so there is
// nothing here to override.
func applyShellCmdLine(c *exec.Cmd, shell, script string) {}

// ShellRunFlag is a Windows-only correction for cmd.exe, which cannot
// run a file given positionally. Every shell here can, so there is no
// flag to add.
func ShellRunFlag(shell string) string { return "" }

// shellSeparator ends one command in a Shell string so another can
// follow. `;` on a POSIX shell, `&` in cmd.exe.
const shellSeparator = ";"

// wantOnFallbackPath is a directory the fallback search path must name,
// for the test that checks it is a usable path on this platform.
const wantOnFallbackPath = "/usr/bin"
