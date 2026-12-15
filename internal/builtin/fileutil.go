package builtin

import (
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/edlitmus/halite/internal/atomicfile"
	"github.com/edlitmus/halite/internal/states"
)

// writeAtomic writes a file the only way a configuration management system
// should: to a temporary file in the *target directory*, fsynced, then
// renamed into place.
//
// The temporary file goes in the target directory rather than in /tmp so
// that the rename is within one filesystem and is therefore atomic; a
// cross-device rename degrades to a copy, and a copy that is interrupted
// leaves a half-written configuration file behind. SPEC section 13.5.
//
// internal/atomicfile holds the idiom, which six packages had a copy of.
//
// **A replaced file keeps its owner and group.** The rename puts a new
// file in place, owned by whoever ran the write, and nothing here used to
// put the old owner back: only file.managed did, after DIVERGENCE 5.253,
// so every other writer -- file.replace, file.line, file.append,
// file.blockreplace, file.comment, file.sed, file.serialize, and the
// modules that rewrite /etc/hosts, sysctl.conf, fstab and the rest --
// turned a `postgres:postgres 0640` file into `root:root 0640` (issue 321,
// M-20). That is the 5.253 outage, waiting in forty other places.
//
// The temporary file is given the owner before the rename, so there is no
// moment at which the file is in place with the wrong one. A caller that
// was asked for a user or group still applies it afterwards and wins. An
// unprivileged run cannot give a file to another account, and that is
// tolerated rather than failed, which is what it got before; as root, which
// is how a node runs, it does not happen. The ACL and the other extended
// attributes (SELinux context included) are carried by atomicfile itself, for
// every writer, not only this one (DIVERGENCE 5.492).
func writeAtomic(path string, data []byte, mode os.FileMode) error {
	was, err := os.Lstat(path)
	if err != nil || !was.Mode().IsRegular() {
		return atomicfile.Write(path, data, mode)
	}
	return atomicfile.WritePrepared(path, data, mode, func(tmp string) error {
		if err := keepOwnership(tmp, was); err != nil && !errors.Is(err, fs.ErrPermission) {
			return err
		}
		return nil
	})
}

// followLink is the file a file state's write to path should replace:
// path itself, or, when path is a symbolic link, the file it points to.
//
// **A file state edits through a link; it does not replace it** (issue
// 321, M-19). writeAtomic renames a new file over the path, and over a
// link that put a regular file where the link was: `file.managed` on
// `sites-enabled/app.conf` left the real configuration stale, made a new
// file with the link's 0777 (Lstat's mode, on Linux) and called it
// converged, and the edit functions did the same after reading through
// the link. Salt's file.managed follows by default (`follow_symlinks:
// True`), and so do these now.
//
// Only the file states. writeAtomic itself does not follow, because some
// of its callers must not: the timezone module writes /etc/localtime,
// which on many systems is a link into the zoneinfo database, and
// following it would rewrite the zone file every other process reads.
//
// A link that does not resolve is refused by name rather than replaced
// or followed into a file nobody asked for.
//
// **Nor is a link another account could have planted.** Following every
// link, as this first did, let any account that can write a directory a
// root state writes into -- its home, an app directory handed over with
// `user:` -- point the state at any file on the machine: `file.managed`
// with `mode: 0644` wrote the tree's contents into a 0600 file outside
// the directory and made it 0644, and every edit wrote through the link
// the same way. ssh_account.go's noLink already refused a link in exactly
// that kind of directory; this did not, and the two must agree. A link is
// now followed only when only root could have made it and pointed it
// where it points, which resolveTrusted (followlink_unix.go) spells out;
// otherwise it is refused by name and left alone, neither followed nor
// replaced. Salt follows regardless. DIVERGENCE 5.558.
func followLink(path string) (string, error) {
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSymlink == 0 {
		return path, nil
	}
	return resolveTrusted(path)
}

// checkDirsAbove refuses a path whose directories lead through a link
// another account could have planted (openDirTrusted). It checks the
// deepest of them that exists, because a state that makes its parents
// (`makedirs`) names directories that are not there yet, and those
// cannot be links. DIVERGENCE 5.854.
func checkDirsAbove(path string) error {
	for dir := filepath.Dir(path); ; dir = filepath.Dir(dir) {
		root, err := openDirTrusted(dir)
		if err == nil {
			return root.Close()
		}
		if !errors.Is(err, fs.ErrNotExist) || filepath.Dir(dir) == dir {
			return err
		}
	}
}

// writeConfigFile is writeAtomic for the system configuration files the
// modules own (/etc/hosts, hostname, sysctl, fstab, locale.gen, modprobe
// and the package repositories): it writes through a symbolic link at
// path rather than replacing it. Those modules read the file with
// os.ReadFile, which follows a link, and wrote it with a rename, which
// does not -- so on a host where /etc/hostname or /etc/hosts points into
// a managed directory, the module read the real file, compared, and then
// put a regular file where the link was, leaving the real one stale and
// the link gone (issue 321, Low, `atomicfile.Write`). The file states had
// this fixed as M-19; these are the same defect in the other writers.
// The timezone module, which must replace /etc/localtime, does not come
// through here.
//
// **The file keeps its mode**; `mode` is for a file that does not exist
// yet. Each caller passed a constant, 0644 for most, so a sysctl.conf or
// fstab an estate had made 0600 was made world-readable by the first
// state that touched it. Salt opens these files with "w" and truncates
// them in place (hosts.py, linux_sysctl.py, mount.py, read in 3008.3's
// source), which keeps mode, owner and label; writeAtomic already keeps
// the owner, and this keeps the mode. DIVERGENCE 5.471.
//
// What is still not kept is the SELinux label, or any other extended
// attribute or ACL: they belong to the old inode, and the new file gets
// the directory's default. On an SELinux host that is a relabel waiting
// to be noticed. No machine here has SELinux enforcing to show it on.
//
// netplan does not come through here: it sets 0600 on purpose, and puts
// a file back with the mode it had (writeConfigFileMode).
func writeConfigFile(path string, data []byte, mode os.FileMode) error {
	real, err := followLink(path)
	if err != nil {
		return err
	}
	if was, err := os.Stat(real); err == nil && was.Mode().IsRegular() {
		mode = was.Mode().Perm()
	}
	return writeAtomic(real, data, mode)
}

// writeConfigFileMode is writeConfigFile with the mode given, whatever
// the file had: for netplan, which must leave a file 0600, and for a
// rollback that restores a file's previous mode.
func writeConfigFileMode(path string, data []byte, mode os.FileMode) error {
	real, err := followLink(path)
	if err != nil {
		return err
	}
	return writeAtomic(real, data, mode)
}

// hashFile digests a file with the named algorithm.
func hashFile(path, algorithm string) (string, error) {
	h, err := newHash(algorithm)
	if err != nil {
		return "", err
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// hashBytes digests a buffer.
func hashBytes(b []byte, algorithm string) (string, error) {
	h, err := newHash(algorithm)
	if err != nil {
		return "", err
	}
	h.Write(b)
	return hex.EncodeToString(h.Sum(nil)), nil
}

// newHash builds a digest.
//
// MD5 and SHA-1 are deliberately absent here. They exist in halite only to
// verify a source_hash published by an upstream that offers nothing
// better, and that path warns; a state that asks for them as its own
// hash_type is asking for a weaker guarantee than it needs. SPEC section
// 25.3.
func newHash(algorithm string) (hash.Hash, error) {
	switch strings.ToLower(algorithm) {
	case "", "sha256":
		return sha256.New(), nil
	case "sha384":
		return sha512.New384(), nil
	case "sha512":
		return sha512.New(), nil
	}
	return nil, fmt.Errorf("unsupported hash type %q; halite offers sha256, sha384, and sha512", algorithm)
}

// parseMode reads a file mode written as a string, which is the only way a
// mode may be written: an unquoted 0644 is read by YAML 1.1 as the decimal
// 420, and the signature layer refuses it before this is ever reached.
func parseMode(s string) (os.FileMode, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, fmt.Errorf("empty mode")
	}
	n, err := strconv.ParseUint(s, 8, 32)
	if err != nil {
		return 0, fmt.Errorf("%q is not an octal file mode", s)
	}
	if n > 0o7777 {
		return 0, fmt.Errorf("%q is more than a file mode: the highest is 7777", s)
	}
	// The setuid, setgid and sticky digits are not bits of an
	// os.FileMode's permissions: Go keeps them as flags of their own, and
	// os.Chmod reads the flags and ignores a raw 04000. This returned the
	// raw number, so `mode: '4755'` set 0755, and a file that had setuid
	// compared equal to 0755 because only Perm() was compared (issue 321,
	// M-23). They are translated here, and modeBits compares them.
	m := os.FileMode(n & 0o777)
	if n&0o4000 != 0 {
		m |= os.ModeSetuid
	}
	if n&0o2000 != 0 {
		m |= os.ModeSetgid
	}
	if n&0o1000 != 0 {
		m |= os.ModeSticky
	}
	return m, nil
}

// modeBits is the part of a mode a state manages: the permissions and the
// setuid, setgid and sticky flags, and not the file's type.
func modeBits(m os.FileMode) os.FileMode {
	return m & (os.ModePerm | os.ModeSetuid | os.ModeSetgid | os.ModeSticky)
}

// formatMode renders a mode the way an operator writes it, special digit
// included.
func formatMode(m os.FileMode) string {
	n := uint32(m.Perm())
	if m&os.ModeSetuid != 0 {
		n |= 0o4000
	}
	if m&os.ModeSetgid != 0 {
		n |= 0o2000
	}
	if m&os.ModeSticky != 0 {
		n |= 0o1000
	}
	return fmt.Sprintf("%04o", n)
}

// unifiedDiff renders a minimal unified diff between two texts.
//
// It backs `--diff` in test mode, which is the difference between "this
// file would change" and "here is what would change about it".
//
// A binary file is not diffed: it is named, in Salt's words. The line
// diff of two executables is their whole contents written out as text,
// which made replacing a 17 MB halite-node from the tree a 60 MB return.
// The hub refuses a return over transport.MaxReturnBody, so the job that
// did the upgrade, and succeeded, was never answered (DIVERGENCE 5.623).
// Salt's file.get_diff says the same three things for the same reason.
func unifiedDiff(oldText, newText, label string) string {
	if oldText == newText {
		return ""
	}
	if oldBin, newBin := looksBinary(oldText), looksBinary(newText); oldBin || newBin {
		switch {
		case oldBin && newBin:
			return "Replace binary file"
		case oldBin:
			return "Replace binary file with text file"
		case oldText == "":
			// No file, or an empty one: there is no text being
			// replaced, and saying so would describe a file that
			// is not there. Salt reports any new file as "New
			// file"; this keeps the word that matters here.
			return "New binary file"
		default:
			return "Replace text file with binary file"
		}
	}
	oldLines := splitKeepEmpty(oldText)
	newLines := splitKeepEmpty(newText)

	// Trim the common prefix and suffix so the diff shows the change
	// rather than the file.
	start := 0
	for start < len(oldLines) && start < len(newLines) && oldLines[start] == newLines[start] {
		start++
	}
	endOld, endNew := len(oldLines), len(newLines)
	for endOld > start && endNew > start && oldLines[endOld-1] == newLines[endNew-1] {
		endOld--
		endNew--
	}

	const context = 3
	from := max(0, start-context)
	toOld := min(len(oldLines), endOld+context)
	toNew := min(len(newLines), endNew+context)

	var b strings.Builder
	fmt.Fprintf(&b, "--- %s (current)\n+++ %s (managed)\n", label, label)
	fmt.Fprintf(&b, "@@ -%d,%d +%d,%d @@\n", from+1, toOld-from, from+1, toNew-from)
	for i := from; i < start; i++ {
		fmt.Fprintf(&b, " %s\n", oldLines[i])
	}
	for i := start; i < endOld; i++ {
		fmt.Fprintf(&b, "-%s\n", oldLines[i])
	}
	for i := start; i < endNew; i++ {
		fmt.Fprintf(&b, "+%s\n", newLines[i])
	}
	for i := endOld; i < toOld; i++ {
		fmt.Fprintf(&b, " %s\n", oldLines[i])
	}
	return b.String()
}

// binarySniff is how much of a file looksBinary reads: git's figure for
// the same question.
const binarySniff = 8000

// looksBinary reports whether data is a binary file rather than text: a
// NUL byte in its first binarySniff bytes, which is the test git and GNU
// diff use. Salt's is_binary also counts the share of bytes outside
// printable ASCII and calls more than 30% binary, which is true of a
// configuration file written in Japanese or Greek; a file of UTF-8 text
// has no NUL in it, and an executable, an archive or an image has one
// in its first few bytes.
func looksBinary(data string) bool {
	if len(data) > binarySniff {
		data = data[:binarySniff]
	}
	return strings.IndexByte(data, 0) >= 0
}

func splitKeepEmpty(s string) []string {
	if s == "" {
		return nil
	}
	lines := strings.Split(s, "\n")
	// A trailing newline produces a final empty element that is not a
	// line; drop it so the diff does not show a phantom change.
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	return lines
}

// dirOf is filepath.Dir, named locally so the editing helpers do not each
// need the import.
func dirOf(p string) string { return filepath.Dir(p) }

// withWarnings attaches warnings to a result.
//
// A state that cannot carry out part of what it was asked has to say so
// somewhere. Reporting it as a change is wrong — the change would be
// reported again on every run, and never applied — and dropping it is
// worse. SPEC 11.6 gives a result a Warnings field for exactly this.
func withWarnings(r states.Result, warnings []string) states.Result {
	r.Warnings = append(r.Warnings, warnings...)
	return r
}
