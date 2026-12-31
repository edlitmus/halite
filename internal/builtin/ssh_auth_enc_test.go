package builtin

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/halostat/halostat/internal/value"
)

// Public keys made by ssh-keygen (OpenSSH_10.5p1, macOS, 2026-12-16) for
// this test, one of each common type. Only the public halves; the private
// halves were not kept.
const (
	encTestEd25519 = "AAAAC3NzaC1lZDI1NTE5AAAAIL2SWnDExx6j0gTxXI4t3EM9PLPGRGQ0Byn7ZoZVyl3G"
	encTestRSA     = "AAAAB3NzaC1yc2EAAAADAQABAAABAQDTNd9/4E15tqQATvk3PU8QDuh+ULcg7GslREKvJQR/63B7HN8c1WjlBr+FfHy0VJ8N5lw+K9tMZFKFAocx6washp6SZxn4Qvj1e6RQRAz9nncR4iQhRQw+LIa6vdZg6XOY6bvzgbiCzbhoxD3IF6R4W25G94mU6ySQlagw1gfbKJy9+VHpclRTh56rtduNfyNwk4WNGi9V9l8juLsanQuZx4ZFA4YKG3mc8cAhJR8IMFDkjQe909hgPqbgKdktKbWHwpkJE8EqybRPk1qqkQ1rykjgOHbTUVwwaT4G1RpTWVJBaQ+wIit6BZVn+KEofWsRUkDJZWm/48lVo5SAiMax"
	encTestECDSA   = "AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBNpf+02fWa8YOGY2MLBhodWaEgFYnAlJ300xxQMy137OJut7UZ7PTQw4A5ry1IubazJEmsZfYfnTq4xHLtNDwXI="
)

// **A bare key with no `enc` is written with its own type.** The signature
// gives `enc` a default of "", so the "ssh-rsa" fallback in keyBlobFrom
// never ran and the line was written as " AAAA...": no type, which sshd
// skips, so the state reported a key present that granted nothing.
// DIVERGENCE 5.855.
func TestSSHAuthPresentTakesTheTypeFromTheKey(t *testing.T) {
	for _, c := range []struct{ typ, blob string }{
		{"ssh-ed25519", encTestEd25519},
		{"ssh-rsa", encTestRSA},
		{"ecdsa-sha2-nistp256", encTestECDSA},
	} {
		t.Run(c.typ, func(t *testing.T) {
			keys := filepath.Join(t.TempDir(), "authorized_keys")
			res := run(t, New(), "ssh_auth.present", value.MapOf("name", c.blob, "config", keys), false)
			if !res.Succeeded() {
				t.Fatalf("ssh_auth.present failed: %s", res.Comment)
			}
			want := c.typ + " " + c.blob
			if got := strings.TrimSpace(readFile(t, keys)); got != want {
				t.Errorf("the line is %q, want %q", got, want)
			}
		})
	}
}

// **A line sshd would not use is refused, not written.** An `enc` the key
// contradicts, or no `enc` and a key whose type cannot be read, gives a
// line that grants nothing; reporting it present would be a claim the file
// does not back. DIVERGENCE 5.855.
func TestSSHAuthPresentRefusesALineWithNoUsableType(t *testing.T) {
	for _, c := range []struct {
		name string
		args *value.Map
	}{
		{"enc contradicts the key", value.MapOf("name", encTestEd25519, "enc", "ssh-rsa")},
		{"no enc and not a key", value.MapOf("name", "notakeyatall")},
	} {
		t.Run(c.name, func(t *testing.T) {
			keys := filepath.Join(t.TempDir(), "authorized_keys")
			writeFileForTest(t, keys, otherAuthKey+"\n", 0o600)
			c.args.Set("config", keys)
			res := run(t, New(), "ssh_auth.present", c.args, false)
			if res.Succeeded() {
				t.Errorf("succeeded: %s", res.Comment)
			}
			if got := readFile(t, keys); got != otherAuthKey+"\n" {
				t.Errorf("the file changed:\n%s", got)
			}
		})
	}
}
