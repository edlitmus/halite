// Command gpgstandin stands in for gpg in the renderer's tests.
//
// It records the argument vector it was given and copies standard input
// to standard output, which is enough to check the property SPEC 12.6
// actually asks for: the ciphertext reaches gpg on standard input and
// never in the argument vector, where any account on the machine can
// read it out of the process table while the command runs.
//
// A compiled program rather than a shell script, for the reason the
// bridge's test extension is one: the script was `#!/bin/sh`, which is
// not a program on every platform this ships to, and a test that cannot
// run is not a test.
package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func main() {
	// The file to record into is named in the environment rather than
	// in the vector, so that recording does not change what is being
	// recorded.
	if path := os.Getenv("HALOSTAT_STANDIN_ARGV"); path != "" {
		_ = os.WriteFile(path, []byte(strings.Join(os.Args[1:], "\n")+"\n"), 0o600)
	}
	// HALOSTAT_STANDIN_INFLIGHT names a directory in which each running copy
	// keeps a file while it holds for HALOSTAT_STANDIN_HOLD milliseconds, and
	// records how many files it saw beside its own: how many decryptions
	// the renderer had running at once. A count read this way can only
	// undercount, never over, so a limit it shows exceeded was exceeded.
	if dir := os.Getenv("HALOSTAT_STANDIN_INFLIGHT"); dir != "" {
		hold, _ := strconv.Atoi(os.Getenv("HALOSTAT_STANDIN_HOLD"))
		mine := filepath.Join(dir, fmt.Sprintf("running-%d", os.Getpid()))
		_ = os.WriteFile(mine, nil, 0o600)
		time.Sleep(time.Duration(hold) * time.Millisecond / 2)
		running, _ := filepath.Glob(filepath.Join(dir, "running-*"))
		_ = os.WriteFile(filepath.Join(dir, fmt.Sprintf("seen-%d", os.Getpid())),
			[]byte(strconv.Itoa(len(running))), 0o600)
		time.Sleep(time.Duration(hold) * time.Millisecond / 2)
		_ = os.Remove(mine)
	}
	_, _ = io.Copy(os.Stdout, os.Stdin)
}
