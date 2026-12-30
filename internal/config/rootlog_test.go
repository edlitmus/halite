package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A script that runs as root does not open a log in /var/log/halostat. That
// directory belongs to the halostat account, and root opening a file in it
// followed whatever link the account had planted there (findings 118 and
// 119 of the 2026-12-10 audit, DIVERGENCE 5.933).
func TestNoRootScriptLogsInTheHaliteAccountsDirectory(t *testing.T) {
	for _, name := range []string{
		"contrib/openrc/halostat-node",
		"contrib/sysvinit/halostat-node",
		"contrib/rc.d/halostat_node",
		"contrib/rc.d/halostat_highstate",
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
			if strings.Contains(code, "/var/log/halostat/") {
				t.Errorf("%s:%d opens a file in /var/log/halostat as root: %s", name, i+1, code)
			}
		}
	}
}
