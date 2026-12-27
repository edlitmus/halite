//go:build !freebsd

package main

// fileTable is read only on FreeBSD, where the harness's large runs go;
// elsewhere a run is not checked against the host's table.
func fileTable() (maxFiles, openFiles int, ok bool) { return 0, 0, false }
