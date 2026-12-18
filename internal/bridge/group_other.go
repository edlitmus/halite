//go:build !unix

package bridge

import (
	"os"
	"syscall"
)

// signalGroup does nothing here: on Windows the extension's job object
// ends its children with it.
func signalGroup(*os.Process, syscall.Signal) {}
