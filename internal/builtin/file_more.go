package builtin

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/halostat/halostat/internal/exec"
	"github.com/halostat/halostat/internal/regexcompat"
	"github.com/halostat/halostat/internal/signature"
	"github.com/halostat/halostat/internal/states"
	"github.com/halostat/halostat/internal/value"
)

// The rest of the file module's execution functions, SPEC section 15.2.
//
// `file` is the largest module and the most security-sensitive, and these
// are the functions a tree reaches for between the managed-file states:
// ownership and mode, directory creation and removal, path arithmetic,
// and the read-side queries a template asks before deciding what to do.
//
// Every path here is cleaned before use. None of them follows a symlink
// to somewhere the caller did not name without saying so.

func registerFileMore(r *Registries) {
	r.Exec.Add(
		// ---- ownership and mode ----
		exec.Module{
			Sig: signature.Signature{
				Module: "file", Function: "chown",
				Doc: "Set a path's owner and group.",
				Params: []signature.Param{
					req("path", signature.Path, "The path."),
					opt("user", signature.String, "", "The owner. Empty leaves it alone."),
					opt("group", signature.String, "", "The group. Empty leaves it alone."),
				},
				Mutates:  true,
				TestMode: signature.TestReliable,
				Section:  "15.2",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) {
				// applyOwnership rather than os.Chown: it is build-split,
				// so this compiles on Windows, where it refuses with a
				// message instead of pretending to work.
				path := states.Str(args, "path", "")
				if c.Test {
					if err := predictOwnership(path, states.Str(args, "user", ""), states.Str(args, "group", "")); err != nil {
						return nil, err
					}
					return path, nil
				}
				if err := applyOwnership(path, states.Str(args, "user", ""), states.Str(args, "group", "")); err != nil {
					return nil, err
				}
				return path, nil
			},
		},
		exec.Module{
			Sig: signature.Signature{
				Module: "file", Function: "chgrp",
				Doc: "Set a path's group.",
				Params: []signature.Param{
					req("path", signature.Path, "The path."),
					req("group", signature.String, "The group."),
				},
				Mutates:  true,
				TestMode: signature.TestReliable,
				Section:  "15.2",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) {
				path := states.Str(args, "path", "")
				if c.Test {
					if err := predictOwnership(path, "", states.Str(args, "group", "")); err != nil {
						return nil, err
					}
					return path, nil
				}
				if err := applyOwnership(path, "", states.Str(args, "group", "")); err != nil {
					return nil, err
				}
				return path, nil
			},
		},
		exec.Module{
			Sig: signature.Signature{
				Module: "file", Function: "chmod",
				Doc: "Set a path's mode.",
				Params: []signature.Param{
					req("path", signature.Path, "The path."),
					req("mode", signature.Mode, "The mode, quoted, such as '0644'."),
				},
				Mutates:  true,
				TestMode: signature.TestReliable,
				Section:  "15.2",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) {
				path := states.Str(args, "path", "")
				mode, err := parseMode(states.Str(args, "mode", ""))
				if err != nil {
					return nil, err
				}
				if c.Test {
					// The real call fails on a missing path, so the
					// prediction does too; otherwise it answers as the
					// real call would and changes nothing.
					if _, err := os.Lstat(path); err != nil {
						return nil, err
					}
					return path, nil
				}
				if err := applyMode(path, mode); err != nil {
					return nil, err
				}
				return path, nil
			},
		},

		// ---- directories ----
		exec.Module{
			Sig: signature.Signature{
				Module: "file", Function: "mkdir",
				Doc: "Create a directory, and its parents.",
				Params: []signature.Param{
					req("path", signature.Path, "The directory."),
					opt("mode", signature.Mode, "0755", "The mode."),
				},
				Mutates:  true,
				TestMode: signature.TestReliable,
				Section:  "15.2",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) {
				return makeDirs(c, args)
			},
		},
		exec.Module{
			Sig: signature.Signature{
				Module: "file", Function: "makedirs",
				Doc: "Create a path's parent directories, leaving the path itself alone.",
				Params: []signature.Param{
					req("path", signature.Path, "The path whose parents to create."),
					opt("mode", signature.Mode, "0755", "The mode."),
				},
				Mutates:  true,
				TestMode: signature.TestReliable,
				Section:  "15.2",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) {
				// Salt's makedirs creates the *parents* of the path, not
				// the path. A tree calling it with a file path expects the
				// directory it lives in to appear, and creating the file
				// path as a directory instead is how a later write fails
				// with "is a directory".
				mode, err := parseMode(states.Str(args, "mode", "0755"))
				if err != nil {
					return nil, err
				}
				parent := filepath.Dir(filepath.Clean(states.Str(args, "path", "")))
				if c.Test {
					return parent, nil
				}
				if err := mkdirAllTrusted(parent, mode); err != nil {
					return nil, err
				}
				return parent, nil
			},
		},
		exec.Module{
			Sig: signature.Signature{
				Module: "file", Function: "rmdir",
				Doc: "Remove an empty directory.",
				Params: []signature.Param{
					req("path", signature.Path, "The directory."),
				},
				Mutates:  true,
				TestMode: signature.TestReliable,
				Section:  "15.2",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) {
				path := filepath.Clean(states.Str(args, "path", ""))
				// Inside the directory that holds it (DIVERGENCE 5.861.1).
				root, base, err := openParentTrusted(path)
				if err != nil {
					return nil, err
				}
				defer root.Close()
				info, err := root.Lstat(base)
				if err != nil {
					return nil, err
				}
				if !info.IsDir() {
					return nil, fmt.Errorf("%s is not a directory; file.remove removes files", path)
				}
				if c.Test {
					// Whether it is empty is the one thing the real
					// call could still refuse on, and reading the
					// directory answers it without touching it.
					entries, err := fs.ReadDir(root.FS(), base)
					if err != nil {
						return nil, err
					}
					if len(entries) > 0 {
						return nil, fmt.Errorf("%s is not empty; file.remove removes a tree", path)
					}
					return true, nil
				}
				// os.Remove on a directory removes it only when empty,
				// which is what rmdir means. A tree wanting the recursive
				// form asks for file.remove.
				if err := root.Remove(base); err != nil {
					return nil, err
				}
				return true, nil
			},
		},

		// ---- links and moves ----
		exec.Module{
			Sig: signature.Signature{
				Module: "file", Function: "move",
				Doc: "Move a path, across filesystems if need be.",
				Params: []signature.Param{
					req("src", signature.Path, "The source."),
					req("dst", signature.Path, "The destination."),
				},
				Mutates:  true,
				TestMode: signature.TestReliable,
				Section:  "15.2",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) {
				src := filepath.Clean(states.Str(args, "src", ""))
				dst := filepath.Clean(states.Str(args, "dst", ""))
				// Both directories are opened by openDirTrusted, and the
				// move is made between them (DIVERGENCE 5.861.1). It went by
				// path, so a link planted above src moved root's file out,
				// and one above dst moved the tree's file over root's.
				sroot, sbase, err := openParentTrusted(src)
				if err != nil {
					return nil, err
				}
				defer sroot.Close()
				droot, dbase, err := openParentTrusted(dst)
				if err != nil {
					return nil, err
				}
				defer droot.Close()
				if _, err := sroot.Lstat(sbase); err != nil {
					return nil, err
				}
				if c.Test {
					return dst, nil
				}
				if err := moveExecIn(sroot, sbase, droot, dbase, src, dst); err != nil {
					return nil, err
				}
				return dst, nil
			},
		},
		exec.Module{
			Sig: signature.Signature{
				Module: "file", Function: "readlink",
				Doc: "Return what a symlink points at.",
				Params: []signature.Param{
					req("path", signature.Path, "The link."),
					opt("canonicalize", signature.Bool, false, "Resolve the whole chain to a real path."),
				},
				TestMode: signature.TestNotApplicable,
				Section:  "15.2",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) {
				path := states.Str(args, "path", "")
				if states.Bool(args, "canonicalize", false) {
					return filepath.EvalSymlinks(path)
				}
				info, err := os.Lstat(path)
				if err != nil {
					return nil, err
				}
				if info.Mode()&os.ModeSymlink == 0 {
					return nil, fmt.Errorf("%s is not a symlink", path)
				}
				return os.Readlink(path)
			},
		},
		exec.Module{
			Sig: signature.Signature{
				Module: "file", Function: "is_link",
				Doc: "Report whether a path is a symlink.",
				Params: []signature.Param{
					req("path", signature.Path, "The path."),
				},
				TestMode: signature.TestNotApplicable,
				Section:  "15.2",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) {
				info, err := os.Lstat(states.Str(args, "path", ""))
				if err != nil {
					return false, nil
				}
				return info.Mode()&os.ModeSymlink != 0, nil
			},
		},
		exec.Module{
			Sig: signature.Signature{
				Module: "file", Function: "hardlink",
				Doc: "Create a hard link.",
				Params: []signature.Param{
					req("src", signature.Path, "The existing file."),
					req("path", signature.Path, "The new link."),
				},
				Mutates:  true,
				TestMode: signature.TestReliable,
				Section:  "15.2",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) {
				src := filepath.Clean(states.Str(args, "src", ""))
				path := filepath.Clean(states.Str(args, "path", ""))
				// A link at src is followed, by followLink's rule, and the
				// file it leads to is what is linked (DIVERGENCE 5.861.1).
				// os.Link's answer to a link differed by platform:
				// linkat(2) with no flags on Linux linked the link itself.
				// Both directories are opened by openDirTrusted.
				real, err := followLink(src)
				if err != nil {
					return nil, err
				}
				sroot, sbase, err := openParentTrusted(real)
				if err != nil {
					return nil, err
				}
				defer sroot.Close()
				droot, dbase, err := openParentTrusted(path)
				if err != nil {
					return nil, err
				}
				defer droot.Close()
				if c.Test {
					// The two refusals a link would meet, asked without
					// making it: no source, or a path already taken.
					if _, err := sroot.Lstat(sbase); err != nil {
						return nil, err
					}
					if _, err := droot.Lstat(dbase); err == nil {
						return nil, fmt.Errorf("%s already exists", path)
					}
					return path, nil
				}
				if err := linkBetween(sroot, sbase, droot, dbase, real, path); err != nil {
					return nil, err
				}
				return path, nil
			},
		},

		// ---- queries ----
		exec.Module{
			Sig: signature.Signature{
				Module: "file", Function: "access",
				Doc: "Report whether a path exists and answers a test: f, d, r, w, x, or e.",
				Params: []signature.Param{
					req("path", signature.Path, "The path."),
					choice("mode", "e", "The test, as in test(1).", "e", "f", "d", "r", "w", "x", "l"),
				},
				TestMode: signature.TestNotApplicable,
				Section:  "15.2",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) {
				return pathAccess(states.Str(args, "path", ""), states.Str(args, "mode", "e"))
			},
		},
		exec.Module{
			Sig: signature.Signature{
				Module: "file", Function: "check_hash",
				Doc: "Report whether a file's hash matches. The algorithm is taken from the digest's length, or named as `sha256=...`.",
				Params: []signature.Param{
					req("path", signature.Path, "The file."),
					req("file_hash", signature.String, "The expected digest."),
				},
				TestMode: signature.TestNotApplicable,
				Section:  "15.2",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) {
				return checkFileHash(states.Str(args, "path", ""), states.Str(args, "file_hash", ""))
			},
		},
		exec.Module{
			Sig: signature.Signature{
				Module: "file", Function: "grep",
				Doc: "Return the lines of a file matching a regular expression.",
				Params: []signature.Param{
					req("path", signature.Path, "The file."),
					req("pattern", signature.String, "An RE2 regular expression. SPEC section 10.4."),
					opt("ignore_case", signature.Bool, false, "Match without regard to case."),
				},
				TestMode: signature.TestNotApplicable,
				Section:  "15.2",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) {
				re, err := regexcompat.CompileWithFlags(
					states.Str(args, "pattern", ""), states.Bool(args, "ignore_case", false), false, false)
				if err != nil {
					return nil, err
				}
				data, err := os.ReadFile(states.Str(args, "path", ""))
				if err != nil {
					return nil, err
				}
				out := []any{}
				for _, ln := range strings.Split(string(data), "\n") {
					if re.MatchString(ln) {
						out = append(out, ln)
					}
				}
				return out, nil
			},
		},
		exec.Module{
			Sig: signature.Signature{
				Module: "file", Function: "find",
				Doc: "Find paths under a directory, by name pattern and type.",
				Params: []signature.Param{
					req("path", signature.Path, "Where to look."),
					opt("name", signature.String, "", "A shell glob the base name must match."),
					choice("type", "", "Restrict to one kind: f, d, or l.", "", "f", "d", "l"),
					opt("maxdepth", signature.Int, int64(-1), "How deep to go. -1 is unlimited."),
				},
				TestMode: signature.TestNotApplicable,
				Section:  "15.2",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) {
				return findPaths(args)
			},
		},
		exec.Module{
			Sig: signature.Signature{
				Module: "file", Function: "truncate",
				Doc: "Truncate a file to a length.",
				Params: []signature.Param{
					req("path", signature.Path, "The file."),
					opt("length", signature.Int, int64(0), "The new length in bytes."),
				},
				Mutates:  true,
				TestMode: signature.TestReliable,
				Section:  "15.2",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) {
				path := states.Str(args, "path", "")
				// Opened by openFileTrusted rather than truncated by
				// path, which followed a link planted above the file
				// (DIVERGENCE 5.861.1).
				flag := os.O_WRONLY
				if c.Test {
					flag = os.O_RDONLY
				}
				f, err := openFileTrusted(path, flag)
				if err != nil {
					return nil, err
				}
				defer f.Close()
				if c.Test {
					return path, nil
				}
				if err := f.Truncate(states.Int(args, "length", 0)); err != nil {
					return nil, err
				}
				return path, f.Close()
			},
		},

		// ---- path arithmetic, which a template uses far more than a
		// state does ----
		exec.Module{
			Sig: signature.Signature{
				Module: "file", Function: "join",
				Doc:      "Join path components, cleaning the result.",
				Params:   []signature.Param{req("parts", signature.List, "The components.")},
				TestMode: signature.TestNotApplicable,
				Section:  "15.2",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) {
				return filepath.Join(states.Strings(args, "parts")...), nil
			},
		},
		exec.Module{
			Sig: signature.Signature{
				Module: "file", Function: "basename",
				Doc:      "Return the last component of a path.",
				Params:   []signature.Param{req("path", signature.Path, "The path.")},
				TestMode: signature.TestNotApplicable,
				Section:  "15.2",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) {
				return filepath.Base(states.Str(args, "path", "")), nil
			},
		},
		exec.Module{
			Sig: signature.Signature{
				Module: "file", Function: "dirname",
				Doc:      "Return everything but the last component of a path.",
				Params:   []signature.Param{req("path", signature.Path, "The path.")},
				TestMode: signature.TestNotApplicable,
				Section:  "15.2",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) {
				return filepath.Dir(states.Str(args, "path", "")), nil
			},
		},
	)
}

// predictOwnership answers a dry-run chown or chgrp: the path has to be
// there and the names have to resolve, which are the refusals the real
// call would make, and plannedOwnership asks both without changing
// anything. It is the same helper file.managed's own test mode uses.
func predictOwnership(path, wantUser, wantGroup string) error {
	if _, err := os.Lstat(path); err != nil {
		return err
	}
	_, _, err := plannedOwnership(path, true, wantUser, wantGroup)
	return err
}

func makeDirs(c *exec.Context, args *value.Map) (any, error) {
	mode, err := parseMode(states.Str(args, "mode", "0755"))
	if err != nil {
		return nil, err
	}
	path := filepath.Clean(states.Str(args, "path", ""))
	if c.Test {
		return path, nil
	}
	// From the deepest directory that exists, opened by openDirTrusted
	// (DIVERGENCE 5.861.1). os.MkdirAll by path made the directories where a
	// link planted above them led, and applyMode refused only afterwards.
	if err := mkdirAllTrusted(path, mode); err != nil {
		return nil, err
	}
	// MkdirAll applies the mode only to directories it creates, and the
	// umask takes a bite out of that. The leaf gets the mode the caller
	// asked for either way.
	if err := applyMode(path, mode); err != nil {
		return nil, err
	}
	return path, nil
}

// moveExecIn is file.move between two roots: a rename first, which
// replaces dst as rename(2) does, and a copy and a remove when the rename
// fails, as it does across filesystems with EXDEV. Doing that silently is
// right here: `mv` does the same, and a tree asking to move a file does
// not care which filesystem it is on.
//
// Not movePathIn, which file.rename uses: it recreates a link at dbase
// before trying the rename, which fails where dst exists and the rename
// would have replaced it, and its copy merges a directory into one that
// is already there and then removes the source, which rename(2) and `mv`
// refuse. The copy here is of a regular file, written atomically as it
// was before (DIVERGENCE 5.861.1), or of a link or a directory tree to a
// dst that does not exist yet. The rename's error is the one reported
// when the copy cannot be made, because it describes the real problem.
func moveExecIn(src *os.Root, sbase string, dst *os.Root, dbase, source, dest string) error {
	renameErr := renameBetween(src, sbase, dst, dbase, source, dest)
	if renameErr == nil {
		return nil
	}
	info, err := src.Lstat(sbase)
	if err != nil {
		return renameErr
	}
	if info.Mode().IsRegular() {
		data, err := src.ReadFile(sbase)
		if err != nil {
			return err
		}
		if err := writeAtomicIn(dst, dbase, data, info.Mode().Perm()); err != nil {
			return err
		}
		return src.Remove(sbase)
	}
	if _, err := dst.Lstat(dbase); !isNotExist(err) {
		return renameErr
	}
	if err := copyTreeIn(src, sbase, dst, dbase); err != nil {
		return renameErr
	}
	return src.RemoveAll(sbase)
}

// pathAccess answers test(1)'s questions.
func pathAccess(path, mode string) (bool, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return false, nil
	}
	switch mode {
	case "", "e":
		return true, nil
	case "l":
		return info.Mode()&os.ModeSymlink != 0, nil
	}
	// Everything else follows the link, as test(1) does.
	info, err = os.Stat(path)
	if err != nil {
		return false, nil
	}
	switch mode {
	case "f":
		return info.Mode().IsRegular(), nil
	case "d":
		return info.IsDir(), nil
	case "r":
		return accessible(path, os.O_RDONLY), nil
	case "w":
		return accessible(path, os.O_WRONLY), nil
	case "x":
		return info.Mode().Perm()&0o111 != 0, nil
	}
	return false, fmt.Errorf("unknown access test %q", mode)
}

// accessible answers by opening, rather than by reading the mode bits.
// The mode bits are not the answer: an ACL, a read-only mount, or a
// mandatory access control policy all decide this, and only the kernel
// knows about all three.
func accessible(path string, flag int) bool {
	f, err := os.OpenFile(path, flag, 0)
	if err != nil {
		return false
	}
	f.Close()
	return true
}

// checkFileHash compares a file against a digest, taking the algorithm
// from an explicit prefix or from the digest's length.
func checkFileHash(path, expected string) (bool, error) {
	expected = strings.TrimSpace(expected)
	algorithm := ""
	if name, digest, ok := strings.Cut(expected, "="); ok {
		algorithm, expected = strings.ToLower(strings.TrimSpace(name)), strings.TrimSpace(digest)
	}
	if algorithm == "" {
		switch len(expected) {
		case 64:
			algorithm = "sha256"
		case 96:
			algorithm = "sha384"
		case 128:
			algorithm = "sha512"
		case 32:
			return false, fmt.Errorf(
				"that is an MD5 digest, and MD5 collisions are cheap enough that it verifies nothing; " +
					"use the sha256 digest the same source almost certainly also publishes")
		case 40:
			return false, fmt.Errorf(
				"that is a SHA-1 digest, and SHA-1 collisions are within reach; " +
					"use the sha256 digest the same source almost certainly also publishes")
		default:
			return false, fmt.Errorf(
				"cannot tell which algorithm a %d-character digest is; write it as sha256=...", len(expected))
		}
	}
	got, err := hashFile(path, algorithm)
	if err != nil {
		return false, err
	}
	// A case-insensitive compare, because a digest copied from a vendor's
	// page is as likely to be upper case as lower.
	return strings.EqualFold(got, expected), nil
}

func findPaths(args *value.Map) (any, error) {
	root := filepath.Clean(states.Str(args, "path", ""))
	namePattern := states.Str(args, "name", "")
	kind := states.Str(args, "type", "")
	maxDepth := int(states.Int(args, "maxdepth", -1))

	if namePattern != "" {
		// A malformed glob is an error, not a pattern that matches
		// nothing: a tree with a typo should hear about it.
		if _, err := filepath.Match(namePattern, "probe"); err != nil {
			return nil, fmt.Errorf("name pattern %q: %w", namePattern, err)
		}
	}

	out := []any{}
	rootDepth := strings.Count(root, string(filepath.Separator))
	err := filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			// An unreadable subtree is skipped rather than failing the
			// whole search: a find over /etc as a non-root user would
			// otherwise return nothing at all.
			if info != nil && info.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if maxDepth >= 0 && strings.Count(p, string(filepath.Separator))-rootDepth > maxDepth {
			if info.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if p == root {
			return nil
		}
		switch kind {
		case "f":
			if !info.Mode().IsRegular() {
				return nil
			}
		case "d":
			if !info.IsDir() {
				return nil
			}
		case "l":
			if info.Mode()&os.ModeSymlink == 0 {
				return nil
			}
		}
		if namePattern != "" {
			if ok, _ := filepath.Match(namePattern, filepath.Base(p)); !ok {
				return nil
			}
		}
		out = append(out, p)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}
