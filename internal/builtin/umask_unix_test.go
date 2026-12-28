//go:build unix

package builtin

import "syscall"

// Tests here build trees under t.TempDir and expect them private, because
// the code refuses a link or a grain script in a directory other accounts
// can write. Under Ubuntu's login umask 0002 those trees came out 0775 and
// 17 tests failed with the refusal working as intended (issue 1293,
// DIVERGENCE 5.1003). Fixing the umask for the binary makes the suite
// mean the same on every machine; tests about a umask still set their own.
func init() { syscall.Umask(0o022) }
