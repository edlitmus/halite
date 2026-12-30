package builtin

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/halostat/halostat/internal/atomicfile"
	"github.com/halostat/halostat/internal/exec"
	"github.com/halostat/halostat/internal/signature"
	"github.com/halostat/halostat/internal/states"
	"github.com/halostat/halostat/internal/value"
)

// registerArchive installs the archive module.
//
// Extraction is the dangerous half, and it is done with archive/tar and
// archive/zip rather than by shelling out to tar, so that the containment
// check is ours: an entry named ../../etc/passwd, or a symlink pointing
// outside the destination, is refused by name -- and every write then goes
// through an os.Root on the destination, so a symlink that is inside by
// name but outside on disk is refused too (DIVERGENCE 5.300). That is the same property
// SPEC section 13.5 requires of the file server, applied to an archive.
func registerArchive(r *Registries) {
	r.Exec.Add(
		exec.Module{
			Sig: signature.Signature{
				Module: "archive", Function: "list",
				Doc:      "Return the paths inside an archive, without extracting it.",
				Params:   []signature.Param{req("path", signature.Path, "The archive.")},
				TestMode: signature.TestNotApplicable,
				Section:  "15.2",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) {
				names, err := listArchive(states.Str(args, "path", ""))
				if err != nil {
					return nil, err
				}
				return toAnyList(names), nil
			},
		},
		exec.Module{
			Sig: signature.Signature{
				Module: "archive", Function: "extract",
				Doc: "Extract an archive into a directory.",
				Params: []signature.Param{
					req("path", signature.Path, "The archive."),
					req("dest", signature.Path, "Where to extract it."),
					opt("overwrite", signature.Bool, false, "Replace files that already exist."),
				},
				Mutates: true, TestMode: signature.TestReliable,
				Section: "15.2",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) {
				written, err := extractArchive(
					states.Str(args, "path", ""), states.Str(args, "dest", ""),
					states.Bool(args, "overwrite", false), c.Test)
				if err != nil {
					return nil, err
				}
				return toAnyList(written), nil
			},
		},
	)

	r.States.Add(states.Module{
		Sig: signature.Signature{
			Module: "archive", Function: "extracted",
			Doc: "Ensure an archive has been extracted into a directory.",
			Params: []signature.Param{
				pathParam("The destination directory. Defaults to the state ID."),
				req("source", signature.Path, "The archive: a local path, a halostat:// or salt:// URI, or an http(s) URL."),
				opt("source_hash", signature.String, "", "Expected digest of the archive, as `algorithm=digest`. "+
					"Required for an http(s) source unless skip_verify is set."),
				opt("skip_verify", signature.Bool, false,
					"Skip the source_hash check. Only a source that cannot publish a digest justifies it."),
				opt("if_missing", signature.Path, "", "Skip when this path already exists."),
				opt("overwrite", signature.Bool, false, "Replace files that already exist."),
				opt("makedirs", signature.Bool, true, "Create the destination directory."),
				opt("user", signature.String, "", "Own every extracted entry."),
				opt("group", signature.String, "", "The group for every extracted entry."),
				opt("keep_source", signature.Bool, true,
					"Keep a fetched archive in the cache after extracting it. Only a fetched source is cached, "+
						"so this does nothing for a local path -- as in Salt."),
			},
			Mutates:  true,
			TestMode: signature.TestReliable,
			Section:  "15.5",
		},
		Fn: archiveExtracted,
	})
}

// listArchive enumerates an archive's entries.
func listArchive(path string) ([]string, error) {
	if isZip(path) {
		zr, err := zip.OpenReader(path)
		if err != nil {
			return nil, err
		}
		defer zr.Close()
		out := make([]string, 0, len(zr.File))
		for _, f := range zr.File {
			out = append(out, f.Name)
		}
		return out, nil
	}

	f, tr, closers, err := openTar(path)
	if err != nil {
		return nil, err
	}
	defer closeAll(f, closers)

	var out []string
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		out = append(out, h.Name)
	}
	return out, nil
}

func isZip(path string) bool { return strings.HasSuffix(strings.ToLower(path), ".zip") }

// openTar opens a tar, transparently ungzipping it.
func openTar(path string) (*os.File, *tar.Reader, []io.Closer, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, nil, err
	}
	var r io.Reader = f
	var closers []io.Closer
	lower := strings.ToLower(path)
	if strings.HasSuffix(lower, ".gz") || strings.HasSuffix(lower, ".tgz") {
		gz, err := gzip.NewReader(f)
		if err != nil {
			f.Close()
			return nil, nil, nil, err
		}
		closers = append(closers, gz)
		r = gz
	}
	return f, tar.NewReader(r), closers, nil
}

func closeAll(f *os.File, closers []io.Closer) {
	for _, c := range closers {
		c.Close()
	}
	f.Close()
}

// maxArchiveEntry bounds one extracted file, so a decompression bomb
// cannot fill a disk before anything notices. SPEC section 6.5 sets the
// same kind of limit on the wire.
const maxArchiveEntry = 1 << 30

// entryReader hands an archive entry to the writer a buffer at a time and
// holds the two limits as the bytes pass: one entry past maxArchiveEntry,
// and, when there is a budget, the archive past its total.
type entryReader struct {
	r      io.Reader
	name   string
	budget *archiveBudget
	n      int64
}

func (e *entryReader) Read(p []byte) (int, error) {
	n, err := e.r.Read(p)
	e.n += int64(n)
	if e.n > maxArchiveEntry {
		return n, fmt.Errorf("archive entry %q exceeds the %d byte limit", e.name, maxArchiveEntry)
	}
	if e.budget != nil && n > 0 {
		if berr := e.budget.add(e.name, int64(n)); berr != nil {
			return n, berr
		}
	}
	return n, err
}

// archiveLimits bound an archive as a whole. maxArchiveEntry bounds one
// file, and a bomb is not one file: it is a quarter of a million empty
// ones, or nine entries each just inside the limit. Neither number comes
// from a measurement of a real tree. They are set well above the largest
// source tree anyone has put in a state (a kernel is under 100,000 files
// and about a gigabyte) and low enough to be a limit at all, and they are
// constants rather than arguments because an argument is one more thing
// a tree can set to nothing.
type archiveLimits struct {
	entries int
	bytes   int64
}

func defaultArchiveLimits() archiveLimits {
	return archiveLimits{entries: 250_000, bytes: 8 << 30}
}

// archiveBudget is what is left of the limits as an archive is read.
// Entries are counted from the header, whatever becomes of the entry, and
// bytes by what the entry declares or, for a zip whose declaration is not
// trusted, what was actually read: a dry run therefore refuses what a real
// run would, which is the point of a dry run.
type archiveBudget struct {
	limits archiveLimits
	n      int
	bytes  int64
}

func (b *archiveBudget) entry(name string) error {
	b.n++
	if b.n > b.limits.entries {
		return fmt.Errorf("archive holds more than %d entries; stopped at %q", b.limits.entries, name)
	}
	return nil
}

func (b *archiveBudget) add(name string, n int64) error {
	b.bytes += n
	if b.bytes > b.limits.bytes {
		return fmt.Errorf("archive entries total more than %d bytes; stopped at %q", b.limits.bytes, name)
	}
	return nil
}

// extractArchive writes an archive's contents into dest, refusing any
// entry that would land outside it.
//
// Every write, mkdir, remove, and symlink goes through an os.Root opened
// on the destination, not through a path. The name check in
// containedEntry is lexical, and an archive is a sequence of operations
// on a disk, not a list of names: `a/b -> ..` and then `a/b/L -> ../..`
// are each lexically inside the destination, and together make `L/x` a
// path two levels above it. The extractor that checked names and then
// wrote paths wrote there, and removed a file outside the destination to
// put a symlink in its place, overwrite or no. The root resolves each
// component at the moment of the operation and refuses one that leaves,
// so a link already on disk -- planted by the account the destination was
// handed to, or left by an older run -- cannot steer a write either.
// DIVERGENCE 5.300.
func extractArchive(src, dest string, overwrite, dryRun bool) ([]string, error) {
	return extractArchiveWith(src, dest, overwrite, dryRun, defaultArchiveLimits())
}

// extractArchiveWith is extractArchive with its limits named, so that a
// test can use small ones. The limits are a parameter and not a package
// variable because a package variable set by one test is read by another
// that is running beside it.
func extractArchiveWith(src, dest string, overwrite, dryRun bool, limits archiveLimits) (written []string, err error) {
	budget := &archiveBudget{limits: limits}
	absDest, err := filepath.Abs(dest)
	if err != nil {
		return nil, err
	}
	root, err := openExtractRoot(absDest, dryRun)
	if err != nil {
		return nil, err
	}
	if root != nil {
		defer root.Close()
	}
	if isZip(src) {
		return extractZip(src, absDest, root, overwrite, dryRun, budget)
	}

	f, tr, closers, err := openTar(src)
	if err != nil {
		return nil, err
	}
	defer closeAll(f, closers)

	var links []string
	// Every link this run made is checked again against what the run left,
	// on every return and not only the one after the last entry. A link that
	// dangled when it was made can resolve outside once a later entry has
	// supplied the rest of its path; and an entry refused part way -- past
	// the budget, or escaping -- returned before the check, leaving such a
	// link in place for whatever reads the destination next (finding 67 of
	// the 2026-12-10 audit, DIVERGENCE 5.891).
	defer func() {
		if lerr := removeEscapingLinks(root, links); lerr != nil && err == nil {
			err = lerr
		}
	}()
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return written, err
		}
		if err := budget.entry(h.Name); err != nil {
			return written, err
		}
		target, err := containedEntry(absDest, h.Name)
		if err != nil {
			return written, err
		}
		rel := relEntry(absDest, target)

		switch h.Typeflag {
		case tar.TypeDir:
			if !dryRun {
				if err := root.MkdirAll(rel, os.FileMode(h.Mode).Perm()|0o700); err != nil {
					return written, fmt.Errorf("archive entry %q: %w", h.Name, err)
				}
			}
			written = append(written, h.Name)

		case tar.TypeSymlink:
			// A symlink is only written when its target stays inside the
			// destination. A link to /etc/shadow inside an archive is how
			// a later file write escapes. This lexical check is the early,
			// readable refusal that a dry run can also make; the one that
			// holds is linkStaysInside below, after the link exists, because
			// what `../..` means depends on what its parent turned out to be.
			if _, err := containedEntry(absDest, resolveLinkTarget(h.Name, h.Linkname)); err != nil {
				return written, fmt.Errorf("archive entry %q links outside the destination: %w", h.Name, err)
			}
			exists, err := entryExists(root, rel)
			if err != nil {
				return written, fmt.Errorf("archive entry %q: %w", h.Name, err)
			}
			// overwrite governs a symlink as it governs a file. It used to
			// be removed unconditionally, which is how an archive with
			// overwrite unset deleted a file it had steered itself to.
			if exists && !overwrite {
				continue
			}
			if dryRun {
				written = append(written, h.Name)
				continue
			}
			if err := root.MkdirAll(filepath.Dir(rel), 0o755); err != nil {
				return written, fmt.Errorf("archive entry %q: %w", h.Name, err)
			}
			if exists {
				if err := root.Remove(rel); err != nil {
					return written, fmt.Errorf("archive entry %q: %w", h.Name, err)
				}
			}
			if err := root.Symlink(h.Linkname, rel); err != nil {
				return written, fmt.Errorf("archive entry %q: %w", h.Name, err)
			}
			if err := linkStaysInside(root, rel); err != nil {
				_ = root.Remove(rel)
				return written, fmt.Errorf("archive entry %q links outside the destination: %w", h.Name, err)
			}
			links = append(links, rel)
			written = append(written, h.Name)

		case tar.TypeReg:
			if h.Size > maxArchiveEntry {
				return written, fmt.Errorf("archive entry %q is %d bytes, past the %d byte limit", h.Name, h.Size, maxArchiveEntry)
			}
			if err := budget.add(h.Name, h.Size); err != nil {
				return written, err
			}
			if !overwrite {
				exists, err := entryExists(root, rel)
				if err != nil {
					return written, fmt.Errorf("archive entry %q: %w", h.Name, err)
				}
				if exists {
					continue
				}
			}
			if dryRun {
				written = append(written, h.Name)
				continue
			}
			if err := root.MkdirAll(filepath.Dir(rel), 0o755); err != nil {
				return written, fmt.Errorf("archive entry %q: %w", h.Name, err)
			}
			mode := os.FileMode(h.Mode).Perm()
			if mode == 0 {
				mode = 0o644
			}
			// Streamed into the temporary file: an entry used to be read
			// whole into memory first, up to maxArchiveEntry of it, so a
			// one-gigabyte entry cost a gigabyte (issue 321).
			if err := atomicfile.WriteInFrom(root, rel, &entryReader{r: tr, name: h.Name}, mode); err != nil {
				return written, fmt.Errorf("archive entry %q: %w", h.Name, err)
			}
			written = append(written, h.Name)

		default:
			// Device nodes, fifos, hard links, and the rest are skipped
			// rather than created: a state tree has no business shipping
			// one, and creating one from an archive is a privilege
			// question. A hard link in particular is never made, so its
			// Linkname is never resolved against anything.
			continue
		}
	}
	return written, nil
}

// removeEscapingLinks checks every link in links against the tree as it is
// now, removes each one that leads outside it, and reports the first. All
// of them: it used to stop at the first, and leave any after it.
func removeEscapingLinks(root *os.Root, links []string) error {
	var first error
	for _, rel := range links {
		if err := linkStaysInside(root, rel); err != nil {
			_ = root.Remove(rel)
			if first == nil {
				first = fmt.Errorf("archive entry %q links outside the destination: %w", filepath.ToSlash(rel), err)
			}
		}
	}
	return first
}

// openExtractRoot opens the destination as an os.Root.
//
// A dry run does not create the destination, and a destination that does
// not exist has nothing in it, so it gets no root and entryExists reports
// every entry as missing. A real run creates it first, as the path-based
// extractor did implicitly through its MkdirAll of each parent.
func openExtractRoot(absDest string, dryRun bool) (*os.Root, error) {
	if dryRun {
		root, err := os.OpenRoot(absDest)
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return root, err
	}
	if err := os.MkdirAll(absDest, 0o755); err != nil {
		return nil, err
	}
	return os.OpenRoot(absDest)
}

// relEntry is a contained target expressed relative to the destination,
// which is the form an os.Root takes.
func relEntry(absDest, target string) string {
	rel, err := filepath.Rel(absDest, target)
	if err != nil {
		return "."
	}
	return rel
}

// entryExists reports whether something is already at rel, without
// following rel itself. An error that is not "it is not there" -- which
// is what a parent that is a symlink out of the root produces -- is
// returned rather than read as absent, because absent means "write it".
func entryExists(root *os.Root, rel string) (bool, error) {
	if root == nil {
		return false, nil
	}
	_, err := root.Lstat(rel)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return false, err
}

// linkStaysInside resolves the symlink at rel the way the kernel will,
// through whatever is on disk now, and refuses it if that leaves the
// root. A link that does not resolve to anything yet is allowed: an
// archive may ship a link before its target, and the final pass in
// extractArchive checks it again once the target could exist.
func linkStaysInside(root *os.Root, rel string) error {
	_, err := root.Stat(rel)
	if err == nil || errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

func extractZip(src, absDest string, root *os.Root, overwrite, dryRun bool, budget *archiveBudget) ([]string, error) {
	zr, err := zip.OpenReader(src)
	if err != nil {
		return nil, err
	}
	defer zr.Close()

	var written []string
	for _, zf := range zr.File {
		if err := budget.entry(zf.Name); err != nil {
			return written, err
		}
		target, err := containedEntry(absDest, zf.Name)
		if err != nil {
			return written, err
		}
		rel := relEntry(absDest, target)
		if zf.FileInfo().IsDir() {
			if !dryRun {
				if err := root.MkdirAll(rel, 0o755); err != nil {
					return written, fmt.Errorf("archive entry %q: %w", zf.Name, err)
				}
			}
			written = append(written, zf.Name)
			continue
		}
		if !overwrite {
			exists, err := entryExists(root, rel)
			if err != nil {
				return written, fmt.Errorf("archive entry %q: %w", zf.Name, err)
			}
			if exists {
				if err := budget.add(zf.Name, int64(zf.UncompressedSize64)); err != nil {
					return written, err
				}
				continue
			}
		}
		if dryRun {
			if err := budget.add(zf.Name, int64(zf.UncompressedSize64)); err != nil {
				return written, err
			}
			written = append(written, zf.Name)
			continue
		}
		rc, err := zf.Open()
		if err != nil {
			return written, err
		}
		if err := root.MkdirAll(filepath.Dir(rel), 0o755); err != nil {
			rc.Close()
			return written, fmt.Errorf("archive entry %q: %w", zf.Name, err)
		}
		mode := zf.Mode().Perm()
		if mode == 0 {
			mode = 0o644
		}
		// What is read is what is counted, as it is read: a zip's declared
		// size is the archive's own claim, so the budget follows the bytes
		// that actually arrive, and a bomb is stopped at the limit rather
		// than after the whole entry is in memory.
		err = atomicfile.WriteInFrom(root, rel, &entryReader{r: rc, name: zf.Name, budget: budget}, mode)
		rc.Close()
		if err != nil {
			return written, fmt.Errorf("archive entry %q: %w", zf.Name, err)
		}
		written = append(written, zf.Name)
	}
	return written, nil
}

// containedEntry resolves an archive entry name against the destination
// and refuses anything that escapes it.
//
// It is lexical, and so it is the first check rather than the one that
// holds: it cannot know that a directory on the way is a symlink. The
// os.Root every caller then operates through is what knows that.
func containedEntry(absDest, name string) (string, error) {
	if filepath.IsAbs(name) || strings.HasPrefix(name, "/") {
		return "", fmt.Errorf("archive entry %q is an absolute path", name)
	}
	clean := filepath.Clean(filepath.FromSlash(name))
	if clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("archive entry %q escapes the destination", name)
	}
	target := filepath.Join(absDest, clean)
	if target != absDest && !strings.HasPrefix(target, absDest+string(filepath.Separator)) {
		return "", fmt.Errorf("archive entry %q escapes the destination", name)
	}
	return target, nil
}

// resolveLinkTarget expresses a symlink's target relative to the archive
// root, so the containment check can be applied to it.
func resolveLinkTarget(entryName, linkTarget string) string {
	if strings.HasPrefix(linkTarget, "/") {
		return linkTarget
	}
	return filepath.Join(filepath.Dir(entryName), linkTarget)
}

func archiveExtracted(c *exec.Context, args *value.Map) (states.Result, error) {
	dest := states.Str(args, "name", "")
	source := states.Str(args, "source", "")
	if dest == "" || source == "" {
		return states.False("This state needs a destination and a source archive."), nil
	}

	if marker := states.Str(args, "if_missing", ""); marker != "" {
		if _, err := os.Lstat(marker); err == nil {
			return states.True(fmt.Sprintf("%s already exists, so the archive was not extracted.", marker)), nil
		}
	}

	local, verified, tempDir := source, false, ""
	switch scheme, remote, supported := remoteScheme(source); {
	case remote && !supported:
		return states.False(fmt.Sprintf(
			"%s sources are not implemented; Salt fetches them and this build does not yet.", scheme)), nil
	case remote:
		got, err := fetchRemoteArchive(c, args, source)
		if err != nil {
			return states.False(fmt.Sprintf("The archive %s could not be fetched: %v",
				redactedURL(source), err)), nil
		}
		// fetchRemoteArchive checks the digest before it puts the file
		// in place, so a cached copy is one that already matched.
		local, verified, tempDir = got.Path, got.Verified, got.Temp
	case c.Files != nil && strings.Contains(source, "://"):
		fetched, err := c.Files.Fetch(c.Env, source)
		if err != nil {
			return states.False(fmt.Sprintf("The archive %s could not be fetched: %v", source, err)), nil
		}
		local = fetched
	}

	// A node with no cache_dir got a directory of this state's own to
	// hold the archive under its real name. There is no cache for
	// keep_source to keep it in, so it goes either way -- and a
	// highstate every twenty minutes would otherwise leave one behind
	// each time.
	if tempDir != "" {
		defer func() { _ = os.RemoveAll(tempDir) }()
	}

	if expected := states.Str(args, "source_hash", ""); expected != "" && !verified {
		// Streamed rather than read whole: an archive is the one source
		// that can be far larger than the memory it is worth spending,
		// and the estate's is a JDK.
		if err := verifySourceHashFile(c, local, expected); err != nil {
			return states.False(fmt.Sprintf("The archive %s failed its hash check: %v",
				redactedURL(source), err)), nil
		}
	}

	// A dry run reports what is missing, which is also how the state
	// decides whether there is anything to do at all.
	planned, err := extractArchive(local, dest, states.Bool(args, "overwrite", false), true)
	if err != nil {
		return states.False(fmt.Sprintf("The archive %s could not be read: %v", source, err)), nil
	}
	missing := make([]string, 0, len(planned))
	destRoot, err := openExtractRoot(mustAbs(dest), true)
	if err != nil {
		return states.False(fmt.Sprintf("%s could not be opened: %v", dest, err)), nil
	}
	if destRoot != nil {
		defer destRoot.Close()
	}
	for _, name := range planned {
		target, err := containedEntry(mustAbs(dest), name)
		if err != nil {
			return states.False(fmt.Sprintf("%v", err)), nil
		}
		exists, err := entryExists(destRoot, relEntry(mustAbs(dest), target))
		if err != nil {
			return states.False(fmt.Sprintf("The archive entry %q cannot be checked under %s: %v", name, dest, err)), nil
		}
		if !exists {
			missing = append(missing, name)
		}
	}

	wantUser, wantGroup := states.Str(args, "user", ""), states.Str(args, "group", "")

	if len(missing) == 0 && !states.Bool(args, "overwrite", false) {
		// Everything is there. Ownership is still enforced, because Salt
		// enforces it on every run, and re-extracting an archive to
		// correct a group would rewrite every file each time.
		// listArchive, not the dry run: once everything is extracted the
		// dry run reports nothing to write, so it names none of the
		// entries whose ownership is in question. Salt enforces ownership
		// on what `archive.list` reports, which is this.
		entries, err := listArchive(local)
		if err != nil {
			return states.False(fmt.Sprintf("The archive %s could not be listed: %v", source, err)), nil
		}
		fixed, skipped, err := enforceArchiveOwnership(c, dest, entries, wantUser, wantGroup)
		if err != nil {
			return states.False(fmt.Sprintf("The ownership under %s could not be set: %v", dest, err)), nil
		}
		if fixed == 0 {
			return withWarnings(states.True(fmt.Sprintf("The archive %s is already extracted into %s.", source, dest)), skipped), nil
		}
		changes := value.MapOf("ownership", states.Change(nil, ownerLabel(wantUser, wantGroup)))
		if c.Test {
			return withWarnings(states.WouldChange(fmt.Sprintf(
				"%d entries under %s would be given to %s.", fixed, dest, ownerLabel(wantUser, wantGroup)), changes), skipped), nil
		}
		return withWarnings(states.Changed(fmt.Sprintf(
			"%d entries under %s were given to %s.", fixed, dest, ownerLabel(wantUser, wantGroup)), changes), skipped), nil
	}

	changes := value.MapOf("extracted", toAnyList(truncateList(missing, 20)))
	if c.Test {
		return states.WouldChange(
			fmt.Sprintf("%d entries from %s would be extracted into %s.", len(missing), source, dest), changes), nil
	}
	if states.Bool(args, "makedirs", true) {
		if err := os.MkdirAll(dest, 0o755); err != nil {
			return states.False(fmt.Sprintf("%s could not be created: %v", dest, err)), nil
		}
	}
	written, err := extractArchive(local, dest, states.Bool(args, "overwrite", false), false)
	if err != nil {
		return states.False(fmt.Sprintf("The archive %s could not be extracted: %v", source, err)), nil
	}
	_, skipped, err := enforceArchiveOwnership(c, dest, written, wantUser, wantGroup)
	if err != nil {
		return states.False(fmt.Sprintf(
			"The archive was extracted but the ownership under %s could not be set: %v", dest, err)), nil
	}
	// keep_source is about the *cache*, not the archive a tree points at:
	// only a fetched source was copied here, so a local path is untouched
	// whatever this says. Salt draws the same line.
	if local != source && !states.Bool(args, "keep_source", true) {
		if err := os.Remove(local); err != nil && !os.IsNotExist(err) {
			return states.False(fmt.Sprintf(
				"The archive was extracted but the fetched copy could not be removed: %v", err)), nil
		}
	}
	return withWarnings(states.Changed(
		fmt.Sprintf("%d entries from %s were extracted into %s.", len(written), source, dest), changes), skipped), nil
}

// enforceArchiveOwnership gives every entry the archive names to the
// requested owner, and reports how many needed it, and a warning for each
// entry it left alone.
//
// The entries come from the archive rather than from a walk of the
// destination, which is what Salt does too: a directory that already held
// files keeps them, and a state that unpacks into /etc does not take
// ownership of everything already in /etc.
//
// **Deepest first.** An entry is changed through a descriptor, and a hard
// link refused, only in a directory another account can write
// (entryattrs_unix.go), and a symbolic link in such a directory is skipped
// with a warning, because a link's owner cannot be changed there without
// the swap. Giving a directory to `user:` before its contents made every
// directory the archive creates "another account's" by the time its
// contents were reached, so a fresh extraction warned about every link it
// shipped. Children first, the directories are still root's while what is
// in them is changed, and only what sits directly in a destination that
// already belonged to the account is skipped. DIVERGENCE 5.560.
func enforceArchiveOwnership(c *exec.Context, dest string, entries []string, wantUser, wantGroup string) (int, []string, error) {
	if wantUser == "" && wantGroup == "" {
		return 0, nil, nil
	}
	// Through the root, for the reason extractArchive is: the names are
	// the archive's, and this runs as root, so a directory on the way that
	// is a symlink out of the destination would hand whatever it points at
	// to `user:`. DIVERGENCE 5.300.
	root, err := openExtractRoot(mustAbs(dest), true)
	if err != nil || root == nil {
		return 0, nil, err
	}
	defer root.Close()
	ordered := append([]string(nil), entries...)
	sort.SliceStable(ordered, func(i, j int) bool {
		return entryDepth(ordered[i]) > entryDepth(ordered[j])
	})
	fixed := 0
	var skipped []string
	for _, name := range ordered {
		target, err := containedEntry(mustAbs(dest), name)
		if err != nil {
			return fixed, skipped, err
		}
		rel := relEntry(mustAbs(dest), target)
		exists, err := entryExists(root, rel)
		if err != nil {
			return fixed, skipped, fmt.Errorf("archive entry %q: %w", name, err)
		}
		if !exists {
			continue
		}
		// plannedOwnership reads by path; that read is only trusted
		// because the root has just resolved the same name inside the
		// destination, and the change itself is made through the root.
		_, differs, err := plannedOwnership(target, true, wantUser, wantGroup)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return fixed, skipped, err
		}
		if !differs {
			continue
		}
		// In test mode the same call decides and changes nothing, so a
		// dry run refuses a planted hard link as the run would, and does
		// not count an entry the run would skip.
		if err := ownEntryIn(root, rel, wantUser, wantGroup, c.Test); err != nil {
			if why, ok := skippedEntry(err); ok {
				skipped = append(skipped, why)
				continue
			}
			return fixed, skipped, err
		}
		fixed++
	}
	return fixed, skipped, nil
}

// entryDepth is how many directories deep an archive entry name is.
func entryDepth(name string) int {
	return strings.Count(strings.Trim(filepath.ToSlash(name), "/"), "/")
}

func mustAbs(p string) string {
	abs, err := filepath.Abs(p)
	if err != nil {
		return p
	}
	return abs
}

// truncateList keeps a change set readable when an archive holds
// thousands of entries.
func truncateList(in []string, n int) []string {
	if len(in) <= n {
		return in
	}
	out := append([]string{}, in[:n]...)
	return append(out, fmt.Sprintf("... and %d more", len(in)-n))
}
