package builtin

import (
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"unicode"

	"github.com/halostat/halostat/internal/exec"
	"github.com/halostat/halostat/internal/signature"
	"github.com/halostat/halostat/internal/states"
	"github.com/halostat/halostat/internal/value"
)

// registerSSH installs ssh_auth, which manages authorized_keys.
//
// The file is parsed into records rather than pattern-matched, because a
// careless edit to authorized_keys either locks an operator out or leaves
// a key behind that should have gone. The comparison is on the key blob
// itself, not on the whole line, so re-running a state whose comment
// changed does not rewrite the file.
func registerSSH(r *Registries) {
	r.Exec.Add(
		exec.Module{
			Sig: signature.Signature{
				Module: "ssh", Function: "auth_keys",
				Doc:      "Return an account's authorized keys, keyed by the key blob.",
				Params:   []signature.Param{opt("user", signature.String, "", "Whose keys; defaults to the caller's.")},
				TestMode: signature.TestNotApplicable,
				Section:  "15.2",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) {
				path, err := authorizedKeysPath(states.Str(args, "user", ""), "")
				if err != nil {
					return nil, err
				}
				lines, err := sshReadLines(args, path)
				if err != nil {
					return nil, err
				}
				keys := parseAuthorizedKeys(lines)
				out := value.NewMap(len(keys))
				for _, k := range keys {
					if k.Verbatim {
						continue
					}
					out.Set(k.Key, value.MapOf(
						"enc", k.Type,
						"comment", k.Comment,
						"options", toAnyList(k.Options),
					))
				}
				return out, nil
			},
		},
	)

	r.States.Add(
		states.Module{
			Sig: signature.Signature{
				Module: "ssh_auth", Function: "present",
				Doc: "Ensure a public key is in an account's authorized_keys.",
				Params: []signature.Param{
					nameParam("The key blob, or the whole key line. Defaults to the state ID."),
					opt("user", signature.String, "", "Whose authorized_keys; defaults to the caller's."),
					opt("enc", signature.String, "", "The key type, such as ssh-ed25519; read from the key when not given."),
					opt("comment", signature.String, "", "The trailing comment."),
					opt("options", signature.List, nil, "Leading options, such as no-pty."),
					opt("config", signature.Path, "", "An authorized_keys path other than the default."),
				},
				Mutates:    true,
				TestMode:   signature.TestReliable,
				Privileges: []string{signature.PrivTargetAccount},
				Section:    "15.5",
			},
			Fn: sshAuthPresent,
		},
		states.Module{
			Sig: signature.Signature{
				Module: "ssh_auth", Function: "absent",
				Doc: "Ensure a public key is not in an account's authorized_keys.",
				Params: []signature.Param{
					nameParam("The key blob. Defaults to the state ID."),
					opt("user", signature.String, "", "Whose authorized_keys; defaults to the caller's."),
					opt("config", signature.Path, "", "An authorized_keys path other than the default."),
				},
				Mutates:    true,
				TestMode:   signature.TestReliable,
				Privileges: []string{signature.PrivTargetAccount},
				Section:    "15.5",
			},
			Fn: sshAuthAbsent,
		},
	)
}

// authKey is one authorized_keys record.
type authKey struct {
	Options []string
	Type    string
	Key     string
	Comment string
	// Raw holds a comment, a blank line, or anything this build does
	// not understand, preserved verbatim.
	Raw string
	// Verbatim says Raw is the whole of this record, which a bare
	// `Raw != ""` cannot: a blank line has an empty Raw and is not a
	// key. Reading it as one put an entry under the empty string into
	// `ssh.auth_keys`.
	Verbatim bool
}

func (k authKey) String() string {
	if k.Verbatim {
		return k.Raw
	}
	var parts []string
	if len(k.Options) > 0 {
		parts = append(parts, strings.Join(k.Options, ","))
	}
	parts = append(parts, k.Type, k.Key)
	if k.Comment != "" {
		parts = append(parts, k.Comment)
	}
	return strings.Join(parts, " ")
}

// parseAuthorizedKeys reads the file into records.
func parseAuthorizedKeys(lines []string) []authKey {
	var out []authKey
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			out = append(out, authKey{Raw: line, Verbatim: true})
			continue
		}
		k, ok := parseAuthKeyLine(trimmed)
		if !ok {
			out = append(out, authKey{Raw: line, Verbatim: true})
			continue
		}
		out = append(out, k)
	}
	return out
}

// parseAuthKeyLine splits one line. The type is found by looking for the
// first field that looks like a key type, because the options field ahead
// of it may contain spaces inside quotes.
func parseAuthKeyLine(line string) (authKey, bool) {
	fields := strings.Fields(line)
	for i, f := range fields {
		if !looksLikeKeyType(f) {
			continue
		}
		if i+1 >= len(fields) {
			return authKey{}, false
		}
		k := authKey{Type: f, Key: fields[i+1]}
		if i > 0 {
			k.Options = strings.Split(strings.Join(fields[:i], " "), ",")
		}
		if i+2 < len(fields) {
			k.Comment = strings.Join(fields[i+2:], " ")
		}
		return k, true
	}
	return authKey{}, false
}

func looksLikeKeyType(s string) bool {
	switch {
	case strings.HasPrefix(s, "ssh-"),
		strings.HasPrefix(s, "ecdsa-sha2-"),
		strings.HasPrefix(s, "sk-ssh-"),
		strings.HasPrefix(s, "sk-ecdsa-"):
		return true
	}
	return false
}

// authorizedKeysPath resolves where an account's keys live.
func authorizedKeysPath(username, override string) (string, error) {
	if override != "" {
		return override, nil
	}
	var u *user.User
	var err error
	if username == "" {
		u, err = user.Current()
	} else {
		u, err = user.Lookup(username)
	}
	if err != nil {
		return "", fmt.Errorf("the account %q could not be resolved: %w", username, err)
	}
	if u.HomeDir == "" {
		return "", fmt.Errorf("the account %q has no home directory", u.Username)
	}
	return filepath.Join(u.HomeDir, ".ssh", "authorized_keys"), nil
}

// keyBlobFrom reads the key out of a state's `name`, which may be the bare
// blob or a whole key line pasted from somewhere.
func keyBlobFrom(args *value.Map) authKey {
	name := strings.TrimSpace(states.Str(args, "name", ""))
	if k, ok := parseAuthKeyLine(name); ok {
		// Explicit arguments still win over what the line carried.
		if enc := states.Str(args, "enc", ""); enc != "" {
			k.Type = enc
		}
		if comment := states.Str(args, "comment", ""); comment != "" {
			k.Comment = comment
		}
		if opts := states.Strings(args, "options"); len(opts) > 0 {
			k.Options = opts
		}
		return k
	}
	// The type comes from `enc` or, without one, from the blob, which
	// names its own type in its first field. It was
	// states.Str(args, "enc", "ssh-rsa"), but the signature gives `enc` a
	// default of "", which Bind always fills in, so the fallback never
	// ran: a bare blob with no `enc` was written as " AAAA...", a line
	// with no type, which sshd skips, so the key the state reported
	// present granted nothing. Salt's default is ssh-rsa, and a guess
	// would still be wrong for every other kind of key; the blob is
	// never wrong about itself. DIVERGENCE 5.855.
	typ := states.Str(args, "enc", "")
	if typ == "" {
		typ = blobKeyType(name)
	}
	return authKey{
		Type:    typ,
		Key:     name,
		Comment: states.Str(args, "comment", ""),
		Options: states.Strings(args, "options"),
	}
}

// blobKeyType reads the key type out of a public key blob: base64 of an
// SSH wire-format string, a four-byte big-endian length and then the type,
// as RFC 4253 section 6.6 lays out every public key. It returns "" when the
// blob does not decode to one, which is the caller's cue to ask for `enc`
// rather than guess.
func blobKeyType(blob string) string {
	raw, err := base64.StdEncoding.DecodeString(blob)
	if err != nil {
		// Without its padding, as a hand-copied blob sometimes is.
		raw, err = base64.RawStdEncoding.DecodeString(strings.TrimRight(blob, "="))
		if err != nil {
			return ""
		}
	}
	if len(raw) < 4 {
		return ""
	}
	n := binary.BigEndian.Uint32(raw)
	if n == 0 || n > 64 || uint64(len(raw)-4) < uint64(n) {
		return ""
	}
	typ := string(raw[4 : 4+n])
	for _, r := range typ {
		// Key type names are printable ASCII without spaces (RFC 4250
		// section 4.6.1); anything else means this was not a key.
		if r <= ' ' || r > '~' {
			return ""
		}
	}
	return typ
}

// checkAuthKey refuses a key whose fields would not stay on its one line.
//
// authorized_keys is a line per key, and String joins the fields with
// spaces, so a newline or carriage return in a comment, an option, the
// type or the key started a second line, and a second line is a second
// key that sshd accepts: `comment: "x\nssh-ed25519 <key> attacker"` gave
// an attacker a login, and the state reported the one key added (issue
// 321, section 5). shadow already refused this; ssh did not. The type and
// the key are single tokens, so whitespace in them is refused too; an
// option may hold spaces inside its quotes (`command="..."`), and a
// comment may hold spaces, as sshd allows.
func checkAuthKey(k authKey) error {
	for _, f := range []struct{ name, v string }{
		{"enc", k.Type}, {"key", k.Key}, {"comment", k.Comment}, {"options", strings.Join(k.Options, ",")},
	} {
		if strings.IndexFunc(f.v, unicode.IsControl) >= 0 {
			return fmt.Errorf("the %s holds a newline or another control character, which would start another line of authorized_keys", f.name)
		}
	}
	if strings.ContainsAny(k.Type, " \t") || strings.ContainsAny(k.Key, " \t") {
		return fmt.Errorf("the key type and the key are one word each, and %q %q are not", k.Type, k.Key)
	}
	return nil
}

func sshAuthPresent(c *exec.Context, args *value.Map) (states.Result, error) {
	// The name is parsed into fields, and strings.Fields splits on a
	// newline as readily as on a space, so "<key>\nssh-ed25519 <other>"
	// came out as the other key, with the first as an option. It is
	// checked as written, before it is parsed.
	if strings.IndexFunc(strings.TrimSpace(states.Str(args, "name", "")), unicode.IsControl) >= 0 {
		return states.False("The key was not written: the name holds a newline or another control character, which would start another line of authorized_keys."), nil
	}
	want := keyBlobFrom(args)
	if want.Key == "" {
		return states.False("This state needs a public key."), nil
	}
	if err := checkAuthKey(want); err != nil {
		return states.False(fmt.Sprintf("The key was not written: %v.", err)), nil
	}
	// A line with no type, or a type the blob contradicts, is a line sshd
	// will not use for a login, so writing it and reporting the key present
	// would be a claim the file does not back. DIVERGENCE 5.855.
	if want.Type == "" {
		return states.False("The key was not written: its type could not be read from the key, so give it as `enc`, such as ssh-ed25519."), nil
	}
	if own := blobKeyType(want.Key); own != "" && own != want.Type {
		return states.False(fmt.Sprintf("The key was not written: `enc` is %s, but the key's own type is %s, and sshd would not accept the line.", want.Type, own)), nil
	}
	path, err := authorizedKeysPath(states.Str(args, "user", ""), states.Str(args, "config", ""))
	if err != nil {
		return states.False(fmt.Sprintf("%v", err)), nil
	}

	lines, err := sshReadLines(args, path)
	if err != nil {
		return states.False(err.Error()), nil
	}
	existing := parseAuthorizedKeys(lines)
	for i, k := range existing {
		if k.Key != want.Key {
			continue
		}
		// The key is there. Only the options and the comment can differ,
		// and neither is a reason to rewrite unless the state named them.
		if sameKeyDetails(k, want, args) {
			return states.True(fmt.Sprintf("The key is already present in %s.", path)), nil
		}
		existing[i] = want
		return writeAuthKeys(c, args, path, existing, value.MapOf(
			shortKey(want.Key), states.Change(k.String(), want.String())),
			fmt.Sprintf("The key's options were updated in %s.", path))
	}

	existing = append(existing, want)
	return writeAuthKeys(c, args, path, existing, value.MapOf(
		shortKey(want.Key), states.Change(nil, "present")),
		fmt.Sprintf("The key was added to %s.", path))
}

// sameKeyDetails reports whether the stored record already matches what
// the state asked for, considering only the fields it named.
func sameKeyDetails(have, want authKey, args *value.Map) bool {
	if len(states.Strings(args, "options")) > 0 && strings.Join(have.Options, ",") != strings.Join(want.Options, ",") {
		return false
	}
	if states.Str(args, "comment", "") != "" && have.Comment != want.Comment {
		return false
	}
	return true
}

func sshAuthAbsent(c *exec.Context, args *value.Map) (states.Result, error) {
	want := keyBlobFrom(args)
	path, err := authorizedKeysPath(states.Str(args, "user", ""), states.Str(args, "config", ""))
	if err != nil {
		return states.False(fmt.Sprintf("%v", err)), nil
	}

	lines, err := sshReadLines(args, path)
	if err != nil {
		return states.False(err.Error()), nil
	}
	existing := parseAuthorizedKeys(lines)
	kept := make([]authKey, 0, len(existing))
	found := false
	for _, k := range existing {
		if k.Key == want.Key && !k.Verbatim {
			found = true
			continue
		}
		kept = append(kept, k)
	}
	if !found {
		return states.True(fmt.Sprintf("The key is already absent from %s.", path)), nil
	}
	return writeAuthKeys(c, args, path, kept, value.MapOf(
		shortKey(want.Key), states.Change("present", nil)),
		fmt.Sprintf("The key was removed from %s.", path))
}

// writeAuthKeys renders and writes the file, creating ~/.ssh with the mode
// sshd insists on.
func writeAuthKeys(c *exec.Context, args *value.Map, path string, keys []authKey, changes *value.Map, comment string) (states.Result, error) {
	var b strings.Builder
	for _, k := range keys {
		b.WriteString(k.String())
		b.WriteByte('\n')
	}
	if c.Test {
		return states.WouldChange(strings.Replace(comment, " was ", " would be ", 1), changes), nil
	}
	// sshd refuses an authorized_keys file that is group or world
	// writable, and refuses a .ssh directory that is either, so both modes
	// are set rather than left to the umask. Through the account's home as
	// an os.Root when the file is a named account's own: see
	// sshAccountFile.
	if err := sshWriteFile(args, path, []byte(b.String()), 0o600); err != nil {
		return states.False(err.Error()), nil
	}
	return states.Changed(comment, changes), nil
}

// giveToAccount hands a file written for a named account -- and the
// account's ~/.ssh, when the file is the default one inside it -- to
// that account.
//
// Both modules wrote as whoever ran them, and a node runs as root, so
// `ssh_auth.present` with `user: deploy` made ~deploy/.ssh and its
// authorized_keys owned by root. sshd reads authorized_keys as the
// account it is authenticating; a root-owned 0600 file in a root-owned
// 0700 directory is one that account cannot read, so the key the state
// reported adding did not work. Measured on CI's live legs by
// TestLiveSSHFilesForAnotherAccount (DIVERGENCE 5.200).
//
// Nothing changes for a state that names no account: the file is the
// caller's own and already its. A `config` path is a file the caller
// chose, so only that file is handed over, not the directory it is in.
// Windows keeps its owner model and is not touched here.
func giveToAccount(args *value.Map, path string) error {
	account := states.Str(args, "user", "")
	if account == "" || runtime.GOOS == "windows" {
		return nil
	}
	u, err := user.Lookup(account)
	if err != nil {
		return fmt.Errorf("the account %q could not be resolved to hand it %s: %v", account, path, err)
	}
	if states.Str(args, "config", "") == "" {
		if err := applyOwnership(filepath.Dir(path), u.Uid, u.Gid); err != nil {
			return fmt.Errorf("%s could not be given to %s: %v", filepath.Dir(path), account, err)
		}
	}
	if err := applyOwnership(path, u.Uid, u.Gid); err != nil {
		return fmt.Errorf("%s could not be given to %s: %v", path, account, err)
	}
	return nil
}

// shortKey renders a key blob for a change set without printing the whole
// thing.
func shortKey(key string) string {
	if len(key) <= 20 {
		return key
	}
	return key[:12] + "..." + key[len(key)-8:]
}
