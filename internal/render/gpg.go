package render

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/halostat/halostat/internal/value"
)

// The gpg renderer decrypts an existing Salt tree's encrypted pillar.
// SPEC section 12.6 fixes the shape of it: shell out to the system gpg
// binary, link no OpenPGP library, and pass the ciphertext on standard
// input and never on the command line.
//
// That last rule is the same one the account password obeys, for the
// same reason: an argument vector is readable by every account on the
// machine for as long as the process lives. Here it also keeps the
// ciphertext out of any audit log that records command lines.
//
// Nothing in this file logs a plaintext, and no error message quotes a
// value. A decryption failure names the file and the key path, which is
// what an operator needs to find it, and nothing of what was in it.

const pgpHeader = "-----BEGIN PGP MESSAGE-----"

// GPGOptions configure the decryption. Every field has a working default,
// so a tree that says nothing gets the system gpg and its own keyring.
type GPGOptions struct {
	// Binary is the gpg to run. Empty looks for gpg on PATH.
	Binary string
	// Home is GNUPGHOME. Empty leaves the environment's.
	Home string
	// Timeout bounds one decryption. Zero means 30 seconds.
	Timeout time.Duration
}

func (o GPGOptions) binary() string {
	if o.Binary != "" {
		return o.Binary
	}
	return "gpg"
}

func (o GPGOptions) timeout() time.Duration {
	if o.Timeout > 0 {
		return o.Timeout
	}
	return 30 * time.Second
}

// decryptGPG walks parsed data and replaces every PGP message with its
// plaintext, leaving everything else alone. source is the file the data
// was rendered from, and only a message written in it is decrypted (see
// sourceMessages).
func decryptGPG(v any, source string, opts Options) (any, error) {
	// SPEC 12.6: absent gpg fails at load rather than at first use, so
	// the binary is resolved once before the walk rather than at the
	// first encrypted value found.
	g := opts.GPG
	path, err := exec.LookPath(g.binary())
	if err != nil {
		return nil, fmt.Errorf("the gpg renderer needs the %s binary, which is not on PATH: %w", g.binary(), err)
	}
	return walkDecrypt(v, path, g, nil, opts.OnSecret, sourceMessages(source))
}

const pgpFooter = "-----END PGP MESSAGE-----"

// sourceMessages is every PGP message written in a file's source, each
// with its whitespace removed, which is how the gpg stage compares them:
// YAML takes a block scalar's indentation off before the stage sees it.
//
// The gpg stage decrypted any message in the rendered value. When a
// template stage runs first, the value holds what the template put
// there, and a pillar template puts the node's grains there, which the
// node reports itself. A node that set a grain to a message encrypted to
// the hub's pillar key -- another node's secret, from the repository, a
// backup or a log -- had it decrypted into its own pillar (finding 86 of
// the 2026-12-10 audit, DIVERGENCE 5.922). Salt's gpg renderer does the
// same, and this is a place halostat does not follow it.
func sourceMessages(source string) map[string]bool {
	out := map[string]bool{}
	for _, m := range pgpMessages(source) {
		out[m] = true
	}
	return out
}

// pgpMessages is each armored message in s, whitespace removed.
func pgpMessages(s string) []string {
	var out []string
	for {
		i := strings.Index(s, pgpHeader)
		if i < 0 {
			return out
		}
		s = s[i:]
		end := strings.Index(s, pgpFooter)
		if end < 0 {
			end = len(s)
		} else {
			end += len(pgpFooter)
		}
		out = append(out, strings.Join(strings.Fields(s[:end]), ""))
		s = s[end:]
	}
}

// walkDecrypt rebuilds the tree, decrypting as it goes. `path` is the key
// path so far, so a failure can say which value failed without saying
// what was in it.
func walkDecrypt(v any, gpgPath string, opts GPGOptions, at []string, onSecret func(string), written map[string]bool) (any, error) {
	switch t := v.(type) {
	case *value.Map:
		out := value.NewMap(t.Len())
		for _, e := range t.Entries() {
			key := value.KeyString(e.Key)
			decrypted, err := walkDecrypt(e.Val, gpgPath, opts, append(at, key), onSecret, written)
			if err != nil {
				return nil, err
			}
			out.SetAt(e.Key, decrypted, e.KeyPos, e.ValPos)
		}
		return out, nil

	case []any:
		out := make([]any, len(t))
		for i, item := range t {
			decrypted, err := walkDecrypt(item, gpgPath, opts, append(at, fmt.Sprintf("[%d]", i)), onSecret, written)
			if err != nil {
				return nil, err
			}
			out[i] = decrypted
		}
		return out, nil

	case string:
		if !strings.Contains(t, pgpHeader) {
			return t, nil
		}
		for _, m := range pgpMessages(t) {
			if !written[m] {
				return nil, fmt.Errorf("%s holds a PGP message that is not written in this file, so it is not decrypted: "+
					"a value a template put there, such as a node's grain, is not this file's secret", pathOf(at))
			}
		}
		plain, err := runGPG(gpgPath, opts, t)
		if err != nil {
			return nil, fmt.Errorf("%s could not be decrypted: %w", pathOf(at), err)
		}
		// Whatever arrived encrypted was encrypted for a reason, so the
		// plaintext is a secret whether or not its key name says so.
		if onSecret != nil {
			onSecret(plain)
		}
		return plain, nil
	}
	return v, nil
}

func pathOf(at []string) string {
	if len(at) == 0 {
		return "the document"
	}
	return strings.Join(at, ":")
}

// maxConcurrentDecrypts bounds the gpg processes one program runs at once.
//
// Every one of them asks the same gpg-agent, whose secure memory is a pool
// of fixed size unless it is started with `auto-expand-secmem`. Run enough
// at once and the agent refuses some with "Cannot allocate memory", which
// fails that node's whole pillar. The hub compiles one pillar per node at
// once and nothing else bounded it, so the number running was the number
// of nodes asking together: after a restart, the whole fleet.
//
// Four, from measurements on gnupg 2.5.24 and libgcrypt 1.12.5 (DIVERGENCE
// 5.856): an RSA-2048 key failed from nine at once and an RSA-4096 key from
// six; and the agent decrypts no faster beyond two at once with RSA-2048,
// or four with RSA-4096, so a fifth would only wait in the agent instead
// of here. The bound is per process: `halostat-hub serve`, `halostat-hub ssh`
// and a lint share one agent, which is why the agent's own option is still
// worth setting.
const maxConcurrentDecrypts = 4

var decryptSlots = make(chan struct{}, maxConcurrentDecrypts)

// runGPG decrypts one message. The ciphertext goes on standard input.
func runGPG(gpgPath string, opts GPGOptions, ciphertext string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), opts.timeout())
	defer cancel()

	// The wait for a slot counts against the same timeout. Unbounded, a
	// hung agent -- as on 2026-12-15 (5.856) -- would hold every slot, and
	// each decryption behind them would wait for all the ones before it
	// instead of failing after the timeout as it did before the bound.
	select {
	case decryptSlots <- struct{}{}:
		defer func() { <-decryptSlots }()
	case <-ctx.Done():
		return "", fmt.Errorf("gpg did not start within %s: %d decryptions were already running, the most this program runs at once",
			opts.timeout(), maxConcurrentDecrypts)
	}

	cmd := exec.CommandContext(ctx, gpgPath,
		"--decrypt",
		// No terminal is attached, so a passphrase prompt would hang
		// until the timeout rather than fail. An agent that already
		// holds the key still works.
		"--batch", "--no-tty",
		// Nothing here should reach the operator's screen or the job
		// return; only the plaintext on stdout is wanted.
		"--quiet", "--yes",
	)
	if opts.Home != "" {
		cmd.Env = append(os.Environ(), "GNUPGHOME="+opts.Home)
	}
	cmd.Stdin = strings.NewReader(ciphertext)

	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	if ctx.Err() != nil {
		return "", fmt.Errorf("gpg did not finish within %s", opts.timeout())
	}
	if err != nil {
		// gpg's diagnostics name the key and the reason, and do not
		// carry the plaintext. They are the useful half of the failure.
		return "", fmt.Errorf("gpg exited non-zero: %s", lastLines(errb.String(), 2))
	}
	// Salt strips the trailing newline gpg adds, and a pillar value that
	// silently gained one would differ from the same value under Salt.
	return strings.TrimSuffix(out.String(), "\n"), nil
}

// lastLines keeps the end of gpg's diagnostics. It warns about the
// configuration on startup and reports the actual failure at the point
// of it, so the first lines are usually about something else entirely.
func lastLines(s string, n int) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "; ")
}
