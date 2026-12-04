//go:build !unix

package main

// ownCPU has no reading here: Getrusage is a Unix call, and the harness
// runs its drivers on Unix. A result from elsewhere leaves the figure out
// rather than reporting a zero nobody measured.
func ownCPU() (float64, bool) { return 0, false }
