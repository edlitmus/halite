//go:build unix

package sshexec

import (
	"path/filepath"
	"strings"
	"testing"
)

// A Windows target, reached through OpenSSH for Windows, has cmd.exe as its
// login shell. Every step here runs `/bin/sh -s`, and the operator was told
// only what cmd.exe says about a path it cannot find (issue 1321). The
// stand-in answers as the Windows Server 2025 host of the 2027-01-01 lab
// did: the stderr line for `/bin/sh -s`, and `ver`'s banner, both copied
// from that run, not written from documentation.
func TestAWindowsTargetIsRefusedByName(t *testing.T) {
	h := newHarness(t, "/var/tmp/halostat-thin")
	ssh := filepath.Join(privateTempDir(t), "ssh")
	writeExec(t, ssh, "#!/bin/sh\nfor a; do last=$a; done\ncat >/dev/null\n"+
		"if [ \"$last\" = 'ver' ]; then printf '\\r\\nMicrosoft Windows [Version 10.0.26100.34034]\\r\\n'; exit 0; fi\n"+
		"printf 'The system cannot find the path specified.\\r\\n' >&2\nexit 1\n")
	h.o.SSH = ssh

	res := h.run()
	if res.Err == nil {
		t.Fatal("a Windows target was run")
	}
	msg := res.Err.Error()
	for _, want := range []string{"web1.example", "cmd.exe", "POSIX shell"} {
		if !strings.Contains(msg, want) {
			t.Errorf("the refusal does not say %q: %s", want, msg)
		}
	}
}

// A POSIX target whose script fails is not called Windows: the probe runs,
// finds no banner, and the script's own failure is what is reported.
func TestAFailingPOSIXTargetIsNotCalledWindows(t *testing.T) {
	h := newHarness(t, "/var/tmp/halostat-thin")
	ssh := filepath.Join(privateTempDir(t), "ssh")
	writeExec(t, ssh, "#!/bin/sh\nfor a; do last=$a; done\ncat >/dev/null\n"+
		"if [ \"$last\" = 'ver' ]; then echo 'sh: ver: not found' >&2; exit 127; fi\n"+
		"echo 'sh: cannot create /var/tmp/x: Read-only file system' >&2\nexit 1\n")
	h.o.SSH = ssh

	res := h.run()
	if res.Err == nil {
		t.Fatal("a failing target reported success")
	}
	if strings.Contains(res.Err.Error(), "cmd.exe") {
		t.Errorf("a POSIX target was called Windows: %v", res.Err)
	}
	if !strings.Contains(res.Err.Error(), "Read-only file system") {
		t.Errorf("the script's own failure was lost: %v", res.Err)
	}
}

// A `thin_dir` written as a Windows path says why it cannot be used.
func TestAWindowsThinDirSaysAgentlessNeedsAPOSIXTarget(t *testing.T) {
	h := newHarness(t, `C:\halostat-thin`)
	res := h.run()
	if res.Err == nil || !strings.Contains(res.Err.Error(), "POSIX") {
		t.Errorf("a Windows thin_dir was not explained: %v", res.Err)
	}
}
