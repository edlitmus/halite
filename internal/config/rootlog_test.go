package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A script that runs as root does not open a log in /var/log/halite. That
// directory belongs to the halite account, and root opening a file in it
// followed whatever link the account had planted there (findings 118 and
// 119 of the 2026-12-10 audit, DIVERGENCE 5.933).
func TestNoRootScriptLogsInTheHaliteAccountsDirectory(t *testing.T) {
	for _, name := range []string{
		"contrib/openrc/halite-node",
		"contrib/sysvinit/halite-node",
		"contrib/rc.d/halite_node",
		"contrib/rc.d/halite_highstate",
	} {
		body, err := os.ReadFile(filepath.Join("..", "..", name))
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(body), "\n") {
			code := strings.TrimSpace(line)
			if strings.HasPrefix(code, "#") {
				continue
			}
			if strings.Contains(code, "/var/log/halite/") {
				t.Errorf("%s:%d opens a file in /var/log/halite as root: %s", name, i+1, code)
			}
		}
	}
}
