//go:build linux

package beacon

import "testing"

func notifierCases() []notifierCase {
	return []notifierCase{{
		name:   "inotify",
		dir:    func(t *testing.T) string { return t.TempDir() },
		config: func(dir string) string { return "    - files:\n        " + dir + ": {}\n" },
	}, {
		name:   "fanotify",
		dir:    liveTmpfs,
		config: func(dir string) string { return "    - mounts:\n        " + dir + ": {}\n" },
	}}
}
