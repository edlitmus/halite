//go:build freebsd || darwin

package beacon

import "testing"

func notifierCases() []notifierCase {
	return []notifierCase{{
		name:   "kqueue",
		dir:    func(t *testing.T) string { return tempDir(t) },
		config: func(dir string) string { return "    - files:\n        " + dir + ": {}\n" },
	}}
}
