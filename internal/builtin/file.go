package builtin

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/halostat/halostat/internal/atomicfile"
	"github.com/halostat/halostat/internal/exec"
	"github.com/halostat/halostat/internal/fileserver"
	"github.com/halostat/halostat/internal/fips"
	"github.com/halostat/halostat/internal/signature"
	"github.com/halostat/halostat/internal/states"
	"github.com/halostat/halostat/internal/value"
)

// registerFile installs the file module, which is the largest and the most
// security-sensitive one in the system.
//
// Every write goes through writeAtomic. Every path is cleaned. A managed
// source is verified against its hash after transfer and before the file
// is moved into place. SPEC section 15.2.
func registerFile(r *Registries) {
	registerFileExec(r)
	registerFileStates(r)
}

func registerFileExec(r *Registries) {
	r.Exec.Add(
		exec.Module{
			Sig: signature.Signature{
				Module: "file", Function: "read",
				Doc:      "Return a file's contents.",
				Params:   []signature.Param{req("path", signature.Path, "The file to read.")},
				TestMode: signature.TestNotApplicable,
				Section:  "15.2",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) {
				b, err := os.ReadFile(states.Str(args, "path", ""))
				if err != nil {
					return nil, err
				}
				return string(b), nil
			},
		},
		exec.Module{
			Sig: signature.Signature{
				Module: "file", Function: "write",
				Doc: "Write a file atomically.",
				Params: []signature.Param{
					req("path", signature.Path, "The file to write."),
					req("contents", signature.String, "What to write."),
					opt("mode", signature.Mode, "0644", "The file mode, written as a quoted string."),
				},
				Mutates: true, TestMode: signature.TestReliable,
				// SPEC 23.5 names file.write among the functions a
				// wildcard never grants. Chosen content at a chosen
				// path is code execution by a slower route: a cron
				// file, an authorized_keys, a unit file, a sudoers
				// line. The permission has to be asked for by name.
				ArbitraryCode: true,
				Section:       "15.2",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) {
				path := states.Str(args, "path", "")
				mode, err := parseMode(states.Str(args, "mode", "0644"))
				if err != nil {
					return nil, err
				}
				if c.Test {
					return fmt.Sprintf("%s would be written", path), nil
				}
				if err := writeAtomic(path, []byte(states.Str(args, "contents", "")), mode); err != nil {
					return nil, err
				}
				return true, nil
			},
		},
		exec.Module{
			Sig: signature.Signature{
				Module: "file", Function: "get_hash",
				Doc: "Return a file's digest.",
				Params: []signature.Param{
					req("path", signature.Path, "The file to digest."),
					choice("form", "sha256", "The digest algorithm.", "sha256", "sha384", "sha512"),
				},
				TestMode: signature.TestNotApplicable,
				Section:  "15.2",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) {
				return hashFile(states.Str(args, "path", ""), states.Str(args, "form", "sha256"))
			},
		},
		exec.Module{
			Sig: signature.Signature{
				Module: "file", Function: "stats",
				Doc:      "Return a file's metadata.",
				Params:   []signature.Param{req("path", signature.Path, "The file to inspect.")},
				TestMode: signature.TestNotApplicable,
				Section:  "15.2",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) {
				return fileStats(states.Str(args, "path", ""))
			},
		},
		exec.Module{
			Sig: signature.Signature{
				Module: "file", Function: "file_exists",
				Doc:      "Report whether a path exists and is a regular file.",
				Params:   []signature.Param{req("path", signature.Path, "The path to test.")},
				TestMode: signature.TestNotApplicable,
				Section:  "15.2",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) {
				info, err := os.Stat(states.Str(args, "path", ""))
				return err == nil && info.Mode().IsRegular(), nil
			},
		},
		exec.Module{
			Sig: signature.Signature{
				Module: "file", Function: "directory_exists",
				Doc:      "Report whether a path exists and is a directory.",
				Params:   []signature.Param{req("path", signature.Path, "The path to test.")},
				TestMode: signature.TestNotApplicable,
				Section:  "15.2",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) {
				info, err := os.Stat(states.Str(args, "path", ""))
				return err == nil && info.IsDir(), nil
			},
		},
		exec.Module{
			Sig: signature.Signature{
				Module: "file", Function: "remove",
				Doc:      "Remove a file or a directory tree.",
				Params:   []signature.Param{req("path", signature.Path, "The path to remove.")},
				Mutates:  true,
				TestMode: signature.TestReliable,
				Section:  "15.2",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) {
				path := filepath.Clean(states.Str(args, "path", ""))
				// Inside the directory that holds it, as file.absent
				// (DIVERGENCE 5.861.1). A path under a directory that is not
				// there is already removed, as os.RemoveAll said.
				root, base, err := openParentTrusted(path)
				if isNotExist(err) {
					return !c.Test, nil
				}
				if err != nil {
					return nil, err
				}
				defer root.Close()
				if c.Test {
					_, err := root.Lstat(base)
					return err == nil, nil
				}
				if err := root.RemoveAll(base); err != nil {
					return nil, err
				}
				return true, nil
			},
		},
	)
}

func fileStats(path string) (*value.Map, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	kind := "file"
	switch {
	case info.IsDir():
		kind = "dir"
	case info.Mode()&os.ModeSymlink != 0:
		kind = "link"
	}
	m := value.MapOf(
		"name", path,
		"type", kind,
		"size", info.Size(),
		"mode", formatMode(info.Mode()),
		"mtime", info.ModTime().Unix(),
	)
	addOwnership(m, path, info)
	return m, nil
}

func registerFileStates(r *Registries) {
	managedParams := []signature.Param{
		pathParam("The file to manage. Defaults to the state ID."),
		opt("source", signature.String, "", "A halostat:// or salt:// URI, an http(s) URL, or a local path."),
		opt("source_hash", signature.String, "", "Expected digest of the source, as `algorithm=digest`. "+
			"Required for an http(s) source unless skip_verify is set."),
		opt("skip_verify", signature.Bool, false, "Skip the source_hash check. Only a source that cannot publish a digest justifies it."),
		{
			Name: "keep_source", Type: signature.Any,
			Doc: "Accepted for compatibility with Salt, which uses it to decide whether a fetched source stays in the node's cache.",
			Ineffective: "this implementation does not keep a separate source cache for file.managed, " +
				"so there is nothing to discard after the file is written",
		},
		// Salt accepts a list of lines here as well as a string, and
		// desiredContents has always handled both; only the signature
		// refused the list.
		opt("contents", signature.Any, nil, "Literal contents, as a string or a list of lines, as an alternative to a source."),
		opt("template", signature.String, "", "Render the source through this engine before writing it. Only jinja is supported."),
		opt("context", signature.Map, nil, "Names added to the source template, overriding defaults."),
		opt("defaults", signature.Map, nil, "Names added to the source template, overridden by context."),
		opt("contents_pillar", signature.String, "", "A pillar key whose value becomes the contents."),
		opt("mode", signature.Mode, "", "The file mode, written as a quoted string such as '0644'."),
		opt("user", signature.String, "", "Owner."),
		opt("group", signature.String, "", "Group."),
		opt("makedirs", signature.Bool, false, "Create the parent directories if they are missing."),
		opt("dir_mode", signature.Mode, "", "Mode for directories created by makedirs. Empty takes the file's mode with the execute bit added to each digit that is not zero, as Salt does (0600 makes 0700), and 0755 when there is no mode."),
		opt("create", signature.Bool, true, "Create the file if it does not exist."),
		opt("replace", signature.Bool, true, "Rewrite the file when its contents differ."),
		opt("backup", signature.String, "", "Keep a copy of the previous contents. `node` keeps "+
			"a timestamped one in the cache, which `file.list_backups` enumerates, and Salt's "+
			"own spelling of that value is accepted beside it. Anything else is a suffix "+
			"written beside the file."),
		opt("show_changes", signature.Bool, true, "Include a unified diff in the changes."),
	}
	managedParams = append(managedParams, checkCmdParams()...)

	r.States.Add(states.Module{
		Sig: signature.Signature{
			Module: "file", Function: "managed",
			Doc:      "Ensure a file exists with the given contents, mode, and ownership.",
			Params:   managedParams,
			Mutates:  true,
			TestMode: signature.TestReliable,
			Section:  "15.5",
		},
		Fn: fileManaged,
	})

	r.States.Add(states.Module{
		Sig: signature.Signature{
			Module: "file", Function: "directory",
			Doc: "Ensure a directory exists with the given mode and ownership.",
			Params: []signature.Param{
				pathParam("The directory to manage."),
				opt("mode", signature.Mode, "", "The directory mode, written as a quoted string."),
				opt("user", signature.String, "", "Owner."),
				opt("group", signature.String, "", "Group."),
				opt("makedirs", signature.Bool, false, "Create the parent directories if they are missing."),
				opt("dir_mode", signature.Mode, "", "Mode for parent directories created by makedirs, and for directories found by recurse. Empty uses 0755 for makedirs and leaves a recursed directory alone."),
				opt("file_mode", signature.Mode, "", "Mode for files found by recurse."),
				opt("recurse", signature.List, nil, "What to enforce below the directory: user, group, mode, silent, ignore_files, ignore_dirs."),
				opt("max_depth", signature.Int, int64(-1), "How deep recurse descends; -1 is unlimited."),
			},
			Mutates:  true,
			TestMode: signature.TestReliable,
			Section:  "15.5",
		},
		Fn: fileDirectory,
	})

	r.States.Add(states.Module{
		Sig: signature.Signature{
			Module: "file", Function: "absent",
			Doc:      "Ensure a path does not exist.",
			Params:   []signature.Param{pathParam("The path to remove.")},
			Mutates:  true,
			TestMode: signature.TestReliable,
			Section:  "15.5",
		},
		Fn: fileAbsent,
	})

	r.States.Add(states.Module{
		Sig: signature.Signature{
			Module: "file", Function: "symlink",
			Doc: "Ensure a symbolic link exists and points where it should.",
			Params: []signature.Param{
				pathParam("The link to create."),
				req("target", signature.Path, "What the link points at."),
				opt("force", signature.Bool, false, "Replace a non-link that is in the way."),
				opt("makedirs", signature.Bool, false, "Create the parent directories if they are missing."),
			},
			Mutates:  true,
			TestMode: signature.TestReliable,
			Section:  "15.5",
		},
		Fn: fileSymlink,
	})

	r.States.Add(states.Module{
		Sig: signature.Signature{
			Module: "file", Function: "touch",
			Doc:      "Ensure a file exists, creating it empty if it does not.",
			Params:   []signature.Param{pathParam("The file to touch.")},
			Mutates:  true,
			TestMode: signature.TestReliable,
			Section:  "15.5",
		},
		Fn: fileTouch,
	})
}

// desiredContents resolves what the file should contain, from a literal,
// from pillar, or from the file server.
func desiredContents(c *exec.Context, args *value.Map) (data []byte, from string, err error) {
	if v, ok := args.Get("contents"); ok && v != nil {
		switch t := v.(type) {
		case string:
			return []byte(ensureTrailingNewline(t)), "contents", nil
		case []any:
			var b strings.Builder
			for _, line := range t {
				b.WriteString(value.KeyString(line))
				b.WriteByte('\n')
			}
			return []byte(b.String()), "contents", nil
		default:
			return nil, "", fmt.Errorf("contents must be a string or a list of lines, found %s", value.TypeName(v))
		}
	}

	if key := states.Str(args, "contents_pillar", ""); key != "" {
		pillar, err := c.PillarOrErr()
		if err != nil {
			return nil, "", err
		}
		v, ok := value.Traverse(pillar, key, ":")
		if !ok {
			return nil, "", fmt.Errorf("contents_pillar names %q, which is not in this node's pillar", key)
		}
		return []byte(ensureTrailingNewline(value.KeyString(v))), "contents_pillar", nil
	}

	source := states.Str(args, "source", "")
	if source == "" {
		return nil, "", nil
	}
	if fileserver.IsManagedURI(source) {
		if c.Files == nil {
			return nil, "", fmt.Errorf("source %q needs a file server, and none is configured for this run", source)
		}
		local, err := c.Files.Fetch(c.Env, source)
		if err != nil {
			return nil, "", fmt.Errorf("fetching %s: %w", source, err)
		}
		b, err := os.ReadFile(local)
		if err != nil {
			return nil, "", err
		}
		return b, source, nil
	}
	// A scheme Salt fetches over the network must not reach the
	// filesystem. It used to: `source: https://...` was handed to
	// os.ReadFile, which answered `open https://...: no such file or
	// directory` -- an error about a path, for something that was never
	// a path, and with the URL's credentials in it.
	if scheme, remote, supported := remoteScheme(source); remote {
		if !supported {
			return nil, "", fmt.Errorf(
				"%s sources are not implemented; Salt fetches them and this build does not yet",
				scheme)
		}
		b, err := fetchRemoteSource(c, args, source)
		if err != nil {
			return nil, "", err
		}
		return b, redactedURL(source), nil
	}

	b, err := os.ReadFile(source)
	if err != nil {
		return nil, "", fmt.Errorf("reading source %s: %w", source, err)
	}
	return b, source, nil
}

func ensureTrailingNewline(s string) string {
	if s == "" || strings.HasSuffix(s, "\n") {
		return s
	}
	return s + "\n"
}

func fileManaged(c *exec.Context, args *value.Map) (states.Result, error) {
	path := states.Str(args, "name", "")
	if path == "" {
		return states.False("This state needs a file path."), nil
	}
	path = filepath.Clean(path)
	path, err := followLink(path)
	if err != nil {
		return states.False(err.Error()), nil
	}

	want, source, err := desiredContents(c, args)
	if err != nil {
		return states.False(fmt.Sprintf("The contents of %s could not be resolved: %v", path, err)), nil
	}

	if expected := states.Str(args, "source_hash", ""); expected != "" && want != nil {
		// `skip_verify` is Salt's, for a source that publishes no
		// digest. It is logged rather than silent: a state that fetches
		// a file over the network and does not check it is worth being
		// able to find later, and an operator who set it once on one
		// state should still see it on every run.
		if states.Bool(args, "skip_verify", false) {
			c.Logf("warn", "skip_verify is set for %s, so its source_hash was not checked", path)
		} else if err := verifySourceHash(c, want, expected); err != nil {
			return states.False(fmt.Sprintf("The source for %s failed its hash check: %v", path, err)), nil
		}
	}

	// Rendering happens after the hash check, so `source_hash` verifies
	// the file that was fetched rather than the output of running it.
	want, err = renderSourceTemplate(c, args, want, source)
	if err != nil {
		return states.False(fmt.Sprintf("The template for %s failed: %v", path, err)), nil
	}

	changes := value.NewMap(4)
	info, statErr := os.Lstat(path)
	exists := statErr == nil

	if !exists && !states.Bool(args, "create", true) {
		return states.True(fmt.Sprintf("%s does not exist and create is false, so nothing was done.", path)), nil
	}

	// Contents.
	//
	// A read that fails is not an empty file. Discarding the error made
	// an unreadable file compare as empty, so the state reported that
	// the contents differed, showed a diff adding the whole file, and
	// rewrote it — and then did the same on the next run and the next,
	// because it still could not read what it had written. A state that
	// cannot see the current contents cannot say whether it converged.
	var current []byte
	if exists && info.Mode().IsRegular() {
		var err error
		current, err = atomicfile.Read(path)
		if err != nil {
			return states.False(fmt.Sprintf(
				"%s exists and could not be read, so this state cannot tell whether it has converged: %v",
				path, err)), nil
		}
	}
	contentsDiffer := want != nil && string(current) != string(want)
	if contentsDiffer && exists && !states.Bool(args, "replace", true) {
		contentsDiffer = false
	}
	if contentsDiffer {
		if states.Bool(args, "show_changes", true) {
			changes.Set("diff", unifiedDiff(string(current), string(want), path))
		} else {
			changes.Set("diff", "<changed>")
		}
	}
	if !exists && want == nil {
		// A managed file with no source and no contents is a request for
		// an empty file, which is what touch means.
		want = []byte{}
		contentsDiffer = true
		changes.Set("file", states.Change(nil, "created"))
	}

	// Mode.
	modeStr := states.Str(args, "mode", "")
	var wantMode os.FileMode
	var modeWarnings []string
	modeDiffers := false
	if modeStr != "" {
		wantMode, err = parseMode(modeStr)
		if err != nil {
			return states.False(fmt.Sprintf("The mode for %s is invalid: %v", path, err)), nil
		}
		if exists {
			// Asked of the platform rather than compared as a number.
			// A mode is the whole answer on unix and no answer at all
			// on Windows, where comparing os.Stat's synthesised 0666
			// against the requested mode meant the state reported a
			// change on every run and never converged.
			differs, change, warning := plannedMode(path, info, wantMode)
			if warning != "" {
				modeWarnings = append(modeWarnings, warning)
			}
			if differs {
				modeDiffers = true
				changes.Set("mode", change)
			}
		}
		if !exists {
			modeDiffers = true
		}
	}

	// Ownership.
	ownerChange, ownerDiffers, err := plannedOwnership(path, exists, states.Str(args, "user", ""), states.Str(args, "group", ""))
	if err != nil {
		return states.False(fmt.Sprintf("The ownership for %s could not be resolved: %v", path, err)), nil
	}
	if ownerDiffers && ownerChange != nil {
		changes.Set("ownership", ownerChange)
	}

	if !contentsDiffer && !modeDiffers && !ownerDiffers {
		return withWarnings(states.True(fmt.Sprintf("%s is already in the requested state.", path)), modeWarnings), nil
	}

	if c.Test {
		// A test run does not reach check_cmd, which is Salt's ordering
		// too: its test branch returns before the check. The command is
		// the operator's and may do anything, and a run that promised
		// to change nothing must not run it. SPEC section 11.6.
		return withWarnings(states.WouldChange(describeFileChange(path, exists, contentsDiffer, modeDiffers, ownerDiffers, source, true), changes), modeWarnings), nil
	}

	// Validated before anything is written, against what is about to be
	// written. A check that runs afterwards has already installed the
	// file it was meant to reject. DIVERGENCE 5.108.
	if len(c.CheckCmd) > 0 {
		// What will be in place: the new contents when they differ, and
		// what is already there when only the mode or the owner does.
		// Salt runs the check on either, because it builds its
		// temporary file from a copy of the destination and then writes
		// the desired contents over it.
		pending := want
		if !contentsDiffer {
			pending = current
		}
		if res, ok := runFileCheckCmd(c, args, path, pending); !ok {
			return withWarnings(res, modeWarnings), nil
		}
	}

	if states.Bool(args, "makedirs", false) {
		if err := makedirsFileState(args, path); err != nil {
			return states.False(fmt.Sprintf("The parent directories of %s could not be created: %v", path, err)), nil
		}
	}
	// Without makedirs, a missing directory is said to be one rather
	// than left to writeAtomic, whose error names the temporary file
	// it tried to create beside the target. DIVERGENCE 5.246.
	if dir, missing, err := missingParent(path); err == nil && missing {
		return parentNotPresent(dir), nil
	}

	if contentsDiffer {
		if backup := states.Str(args, "backup", ""); backup != "" && exists {
			// `node` is this project's spelling and Salt's own value is
			// kept working beside it, because a tree already writes it.
			// Both mean the cache rather than a suffix: a timestamped
			// copy under `<cache_dir>/file_backup`, which
			// `file.list_backups` enumerates and `file.restore_backup`
			// puts back. Any other value is a suffix written beside the
			// file, which is what this argument has always done.
			switch strings.ToLower(backup) {
			case "node", "minion": // lexicon:allow — Salt's own value, kept working
				id, err := keepBackup(c, path, current, 0o600)
				if err != nil {
					return states.False(fmt.Sprintf("The backup of %s could not be kept: %v", path, err)), nil
				}
				changes.Set("backup", id)
			default:
				if err := writeAtomic(path+backup, current, 0o600); err != nil {
					return states.False(fmt.Sprintf("The backup of %s could not be written: %v", path, err)), nil
				}
				changes.Set("backup", path+backup)
			}
		}
		writeMode := wantMode
		if writeMode == 0 {
			if exists {
				writeMode = info.Mode().Perm()
			} else {
				writeMode = 0o644
			}
		}
		if err := writeAtomic(path, want, writeMode); err != nil {
			return states.False(fmt.Sprintf("%s could not be written: %v", path, err)), nil
		}
		// The write put a new file in place, owned by whoever ran it.
		// Give it the replaced file's owner, as the mode just was, and
		// let a requested user or group below override that. Before
		// DIVERGENCE 5.253 neither happened: ownership was compared with
		// the old file, which was right, so the new file kept root and
		// a service lost read access to its own configuration.
		if exists {
			if err := keepOwnership(path, info); err != nil {
				modeWarnings = append(modeWarnings, fmt.Sprintf(
					"%s was rewritten and its previous owner could not be kept: %v", path, err))
			}
		}
	} else if modeDiffers {
		if err := applyMode(path, wantMode); err != nil {
			return states.False(fmt.Sprintf("The mode of %s could not be set: %v", path, err)), nil
		}
	}

	// Applied when it differed, and after any rewrite whatever it was
	// before: the file that was compared is not the file now in place.
	wantUser, wantGroup := states.Str(args, "user", ""), states.Str(args, "group", "")
	if ownerDiffers || (contentsDiffer && (wantUser != "" || wantGroup != "")) {
		if err := applyOwnership(path, wantUser, wantGroup); err != nil {
			return states.False(fmt.Sprintf("The ownership of %s could not be set: %v", path, err)), nil
		}
	}

	return withWarnings(states.Changed(describeFileChange(path, exists, contentsDiffer, modeDiffers, ownerDiffers, source, false), changes), modeWarnings), nil
}

// describeFileChange builds the comment SPEC section 11.6 requires.
//
// The tense is a parameter because the same description serves both
// outcomes, and getting it wrong is not cosmetic: a test run that reports
// "/etc/motd was created" reads as though it happened. An operator
// scanning a --test log for what it is about to do would see a past tense
// and believe the change had already been made.
func describeFileChange(path string, exists, contents, mode, owner bool, source string, planned bool) string {
	var parts []string
	if contents {
		if source != "" && source != "contents" && source != "contents_pillar" {
			parts = append(parts, "its contents from "+source)
		} else {
			parts = append(parts, "its contents")
		}
	}
	if mode {
		parts = append(parts, "its mode")
	}
	if owner {
		parts = append(parts, "its ownership")
	}
	verb := "updated"
	if !exists {
		verb = "created"
	}
	if len(parts) == 0 {
		return fmt.Sprintf("%s is already in the requested state.", path)
	}
	if planned {
		return fmt.Sprintf("%s would be %s: %s.", path, verb, strings.Join(parts, ", "))
	}
	return fmt.Sprintf("%s was %s: %s.", path, verb, strings.Join(parts, ", "))
}

// verifySourceHash checks a fetched source against the digest the state
// declared, before anything is written.
func verifySourceHash(c *exec.Context, data []byte, expected string) error {
	algorithm, digest, err := parseSourceHash(expected)
	if err != nil {
		return err
	}

	if algorithm == "md5" || algorithm == "sha1" {
		// These exist only to verify an upstream that publishes nothing
		// better, and each use is warned about by name. SPEC section 13.5.
		// In FIPS mode they are refused (DIVERGENCE 5.796): before the
		// warning, so a FIPS run does not say it accepted what it is
		// about to refuse, and before anything is written.
		if err := fips.LegacyDigest(algorithm, "source_hash"); err != nil {
			return err
		}
		c.Logf("warn", "source_hash uses %s, which is not collision-resistant; it is accepted only for an upstream that publishes nothing better", algorithm)
		got, err := legacyHash(data, algorithm)
		if err != nil {
			return err
		}
		if got != digest {
			return fmt.Errorf("%s digest is %s, expected %s", algorithm, got, digest)
		}
		return nil
	}

	got, err := hashBytes(data, algorithm)
	if err != nil {
		return err
	}
	if got != digest {
		return fmt.Errorf("%s digest is %s, expected %s", algorithm, got, digest)
	}
	return nil
}

// parseSourceHash splits a `source_hash` into its algorithm and digest.
//
// Salt trees write both `algorithm=digest` and a bare digest whose
// length identifies the algorithm, and both appear in the estate's tree.
func parseSourceHash(expected string) (algorithm, digest string, err error) {
	algorithm, digest, found := strings.Cut(expected, "=")
	if !found {
		// A bare digest is interpreted by its length, which is how Salt
		// trees write it.
		digest = expected
		switch len(digest) {
		case 64:
			algorithm = "sha256"
		case 96:
			algorithm = "sha384"
		case 128:
			algorithm = "sha512"
		case 32:
			algorithm = "md5"
		case 40:
			algorithm = "sha1"
		default:
			return "", "", fmt.Errorf("source_hash %q has no algorithm and its length does not identify one", expected)
		}
	}
	return strings.ToLower(strings.TrimSpace(algorithm)),
		strings.ToLower(strings.TrimSpace(digest)), nil
}

func fileDirectory(c *exec.Context, args *value.Map) (states.Result, error) {
	path := filepath.Clean(states.Str(args, "name", ""))
	changes := value.NewMap(2)

	// Before anything is looked at: os.Lstat below follows every
	// component but the last, so a link another account planted above
	// the directory made this state describe, and then chown, whatever
	// the link led to. DIVERGENCE 5.854.
	if err := checkDirsAbove(path); err != nil {
		return states.False(fmt.Sprintf("%s was not looked at: %v", path, err)), nil
	}

	info, statErr := os.Lstat(path)
	exists := statErr == nil
	if exists && !info.IsDir() {
		return states.False(fmt.Sprintf("%s exists and is not a directory.", path)), nil
	}

	modeStr := states.Str(args, "mode", "")
	var wantMode os.FileMode = 0o755
	var modeWarnings []string
	modeDiffers := false
	if modeStr != "" {
		var err error
		wantMode, err = parseMode(modeStr)
		if err != nil {
			return states.False(fmt.Sprintf("The mode for %s is invalid: %v", path, err)), nil
		}
		if exists {
			differs, change, warning := plannedMode(path, info, wantMode)
			if warning != "" {
				modeWarnings = append(modeWarnings, warning)
			}
			if differs {
				modeDiffers = true
				changes.Set("mode", change)
			}
		}
	}

	ownerChange, ownerDiffers, err := plannedOwnership(path, exists, states.Str(args, "user", ""), states.Str(args, "group", ""))
	if err != nil {
		return states.False(fmt.Sprintf("The ownership for %s could not be resolved: %v", path, err)), nil
	}
	if ownerDiffers && ownerChange != nil {
		changes.Set("ownership", ownerChange)
	}

	// What is under the directory, when `recurse` asks for it. The walk
	// happens before anything is written so that test mode reports the
	// whole plan rather than the directory alone.
	recurse, err := parseRecurse(args)
	if err != nil {
		return states.False(fmt.Sprintf("%s: %v", path, err)), nil
	}
	var below []recurseTarget
	if recurse.any && exists {
		var skipped []string
		below, skipped, err = planRecurse(c, path, recurse, args)
		if err != nil {
			return states.False(fmt.Sprintf("%s could not be walked: %v", path, err)), nil
		}
		modeWarnings = append(modeWarnings, skipped...)
	}

	if exists && !modeDiffers && !ownerDiffers && len(below) == 0 {
		if recurse.any {
			return withWarnings(states.True(fmt.Sprintf(
				"%s and everything under it already have the requested mode and ownership.", path)), modeWarnings), nil
		}
		return withWarnings(states.True(fmt.Sprintf("%s already exists with the requested mode and ownership.", path)), modeWarnings), nil
	}
	if !exists {
		changes.Set("directory", states.Change(nil, "created"))
	}
	for _, e := range recurseChanges(below).Entries() {
		changes.SetAt(e.Key, e.Val, e.KeyPos, e.ValPos)
	}

	if c.Test {
		verb := "updated"
		if !exists {
			verb = "created"
		}
		if len(below) > 0 {
			return withWarnings(states.WouldChange(fmt.Sprintf(
				"The directory %s would be %s, and %d path(s) under it.", path, verb, len(below)), changes), modeWarnings), nil
		}
		return withWarnings(states.WouldChange(fmt.Sprintf("The directory %s would be %s.", path, verb), changes), modeWarnings), nil
	}

	if !exists {
		// The parents get dir_mode and the leaf gets mode. Creating the
		// whole chain with the leaf's mode is how a private directory
		// ends up with a private parent nobody asked for, or the reverse.
		if states.Bool(args, "makedirs", false) {
			// modeOrDefault, not states.Str's fallback: the signature gives
			// dir_mode a default of "" -- it must, because for `recurse` an
			// empty dir_mode leaves directories alone -- so the argument is
			// always present and "0755" was never used. Every `makedirs:
			// true` without a dir_mode failed with "empty mode", though the
			// parameter says empty means 0755. DIVERGENCE 5.854.1.
			dirMode, err := modeOrDefault(states.Str(args, "dir_mode", ""), 0o755)
			if err != nil {
				return states.False(fmt.Sprintf("The dir_mode for %s is invalid: %v", path, err)), nil
			}
			// makeParents sets each parent it creates to dir_mode exactly;
			// os.MkdirAll left them at dir_mode less the umask.
			if err := makeParents(filepath.Dir(path), dirMode, "", ""); err != nil {
				return states.False(fmt.Sprintf("The parent directories of %s could not be created: %v", path, err)), nil
			}
		}
		if err := os.Mkdir(path, wantMode); err != nil {
			return states.False(fmt.Sprintf("%s could not be created: %v", path, err)), nil
		}
		// Mkdir's mode is less the umask, and the node does not set its
		// own: under a service manager's 027 a `mode: '0775'` came out 0750
		// on the run that created it and was "updated" to 0775 by the next
		// (issue 321, M-31). Setting it here makes the first run the one
		// that converges. Mkdir also drops setuid, setgid and sticky.
		if err := applyMode(path, wantMode); err != nil {
			return states.False(fmt.Sprintf("%s was created and its mode could not be set: %v", path, err)), nil
		}
	} else if modeDiffers {
		if err := applyMode(path, wantMode); err != nil {
			return states.False(fmt.Sprintf("The mode of %s could not be set: %v", path, err)), nil
		}
	}
	if ownerDiffers {
		if err := applyOwnership(path, states.Str(args, "user", ""), states.Str(args, "group", "")); err != nil {
			return states.False(fmt.Sprintf("The ownership of %s could not be set: %v", path, err)), nil
		}
	}

	verb := "updated"
	if !exists {
		verb = "created"
	}
	if len(below) > 0 {
		if err := applyRecurse(path, below, args, recurse); err != nil {
			return states.False(fmt.Sprintf("%s: recursing under %s failed: %v", path, path, err)), nil
		}
		return withWarnings(states.Changed(fmt.Sprintf(
			"The directory %s was %s, and %d path(s) under it.", path, verb, len(below)), changes), modeWarnings), nil
	}
	return withWarnings(states.Changed(fmt.Sprintf("The directory %s was %s.", path, verb), changes), modeWarnings), nil
}

func fileAbsent(c *exec.Context, args *value.Map) (states.Result, error) {
	path := filepath.Clean(states.Str(args, "name", ""))
	// Inside the directory that holds it (DIVERGENCE 5.861). os.RemoveAll
	// by path resolved every directory above the name, so with ~/app a link
	// to /etc, `name: /home/deploy/app/conf` removed /etc/conf, as root.
	root, base, err := openParentTrusted(path)
	if err != nil {
		if isNotExist(err) {
			return states.True(fmt.Sprintf("%s is already absent.", path)), nil
		}
		return states.False(fmt.Sprintf("%s was not removed: %v", path, err)), nil
	}
	defer root.Close()
	if _, err := root.Lstat(base); err != nil {
		if isNotExist(err) {
			return states.True(fmt.Sprintf("%s is already absent.", path)), nil
		}
		return states.False(fmt.Sprintf("%s could not be inspected: %v", path, err)), nil
	}
	changes := value.MapOf("removed", path)
	if c.Test {
		return states.WouldChange(fmt.Sprintf("%s would be removed.", path), changes), nil
	}
	if err := root.RemoveAll(base); err != nil {
		return states.False(fmt.Sprintf("%s could not be removed: %v", path, err)), nil
	}
	return states.Changed(fmt.Sprintf("%s was removed.", path), changes), nil
}

func fileSymlink(c *exec.Context, args *value.Map) (states.Result, error) {
	path := filepath.Clean(states.Str(args, "name", ""))
	target := states.Str(args, "target", "")
	if target == "" {
		return states.False("This state needs a target for the link."), nil
	}

	// Inside the directory that holds the link (DIVERGENCE 5.861). By
	// path, `force` removed whatever a link another account had planted
	// above the name led to, and the new link was made there.
	root, base, err := openParentTrusted(path)
	if err != nil && !isNotExist(err) {
		return states.False(fmt.Sprintf("The link %s was not made: %v", path, err)), nil
	}
	// Closed through the variable: when the parent is made below, root is
	// opened then.
	defer func() {
		if root != nil {
			root.Close()
		}
	}()
	var info os.FileInfo
	statErr := fs.ErrNotExist
	if root != nil {
		info, statErr = root.Lstat(base)
	}
	switch {
	case statErr == nil && info.Mode()&os.ModeSymlink != 0:
		current, err := readlinkIn(root, base)
		if err != nil {
			return states.False(fmt.Sprintf("The link %s could not be read: %v", path, err)), nil
		}
		// Compared in the platform's own spelling. Windows stores a
		// link's target with backslashes whatever was passed to
		// CreateSymbolicLink, so a state written `target: /etc/hosts`
		// read back `\etc\hosts`, reported a change, recreated the link,
		// and reported the same change on the next run. The state never
		// converged, and the change it printed was the same path twice.
		if filepath.Clean(current) == filepath.Clean(filepath.FromSlash(target)) {
			return states.True(fmt.Sprintf("The link %s already points at %s.", path, target)), nil
		}
		changes := value.MapOf("target", states.Change(current, target))
		if c.Test {
			return states.WouldChange(fmt.Sprintf("The link %s would be repointed at %s.", path, target), changes), nil
		}
		if err := root.Remove(base); err != nil {
			return states.False(fmt.Sprintf("The old link %s could not be removed: %v", path, err)), nil
		}
		if err := symlinkIn(root, target, base); err != nil {
			return states.False(fmt.Sprintf("The link %s could not be created: %v", path, err)), nil
		}
		return states.Changed(fmt.Sprintf("The link %s was repointed at %s.", path, target), changes), nil

	case statErr == nil:
		if !states.Bool(args, "force", false) {
			return states.False(fmt.Sprintf("%s exists and is not a symbolic link; set force to replace it.", path)), nil
		}
		changes := value.MapOf("replaced", states.Change("a regular path", "a symbolic link to "+target))
		if c.Test {
			return states.WouldChange(fmt.Sprintf("%s would be replaced with a link to %s.", path, target), changes), nil
		}
		if err := root.RemoveAll(base); err != nil {
			return states.False(fmt.Sprintf("%s could not be removed: %v", path, err)), nil
		}
		if err := symlinkIn(root, target, base); err != nil {
			return states.False(fmt.Sprintf("The link %s could not be created: %v", path, err)), nil
		}
		return states.Changed(fmt.Sprintf("%s was replaced with a link to %s.", path, target), changes), nil

	default:
		changes := value.MapOf("link", states.Change(nil, target))
		if c.Test {
			return states.WouldChange(fmt.Sprintf("The link %s would be created pointing at %s.", path, target), changes), nil
		}
		if root == nil {
			// The parent is not there. It is made only with makedirs, and
			// the directories above it are checked first, as file.directory
			// checks them (5.854): a swap between the check and the mkdir
			// can still have an empty directory made, which the open below
			// then refuses.
			if states.Bool(args, "makedirs", false) {
				if err := checkDirsAbove(path); err != nil {
					return states.False(fmt.Sprintf("The link %s was not made: %v", path, err)), nil
				}
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					return states.False(fmt.Sprintf("The parent directories of %s could not be created: %v", path, err)), nil
				}
			}
			if root, base, err = openParentTrusted(path); err != nil {
				return states.False(fmt.Sprintf("The link %s could not be created: %v", path, err)), nil
			}
		}
		if err := symlinkIn(root, target, base); err != nil {
			return states.False(fmt.Sprintf("The link %s could not be created: %v", path, err)), nil
		}
		return states.Changed(fmt.Sprintf("The link %s was created pointing at %s.", path, target), changes), nil
	}
}

func fileTouch(c *exec.Context, args *value.Map) (states.Result, error) {
	path := filepath.Clean(states.Str(args, "name", ""))
	// Whether the file is there is asked inside its directory, opened by
	// the trust rule (DIVERGENCE 5.861). os.Lstat by path walked any link
	// above the name, so a directory another account had swapped for a
	// link answered "already exists" for a file in the directory it led
	// to: nothing was written, and the state reported the wrong file as
	// converged. A directory that is missing is left to writeAtomic, which
	// opens it by the same rule and says so.
	root, base, err := openParentTrusted(path)
	switch {
	case err == nil:
		_, statErr := root.Lstat(base)
		root.Close()
		if statErr == nil {
			return states.True(fmt.Sprintf("%s already exists.", path)), nil
		}
	case !isNotExist(err):
		return states.False(fmt.Sprintf("%s was not created: %v", path, err)), nil
	}
	changes := value.MapOf("file", states.Change(nil, "created"))
	if c.Test {
		return states.WouldChange(fmt.Sprintf("%s would be created empty.", path), changes), nil
	}
	if err := writeAtomic(path, nil, 0o644); err != nil {
		return states.False(fmt.Sprintf("%s could not be created: %v", path, err)), nil
	}
	return states.Changed(fmt.Sprintf("%s was created empty.", path), changes), nil
}

// fileTouchExec is `file.touch` the execution function, which is
// touch(1): create the file if it is missing, and set its access and
// modification times to now if it is there.
//
// **It is not the state, and used to be.** The execution function was
// registered as a thin wrapper round fileTouch, whose doc says "ensure a
// file exists" and which does exactly that: an existing file is
// "already exists" and nothing is written. The execution function's own
// doc said "and update its times if it does", which is what Salt's
// `file.touch` does (`os.utime` on the path) and what anybody calling
// touch expects -- a stamp file whose time is the point, a make target,
// a log rotation trigger. Called on a file that existed, it returned
// true and left the times where they were. Issue 321, section 5;
// DIVERGENCE 5.405.
//
// The state keeps its meaning. A state that rewrote a timestamp on
// every run would report a change on every run, and "ensure it exists"
// is the convergent half of touch.
//
// os.Chtimes follows a symlink, as touch(1) does without -h.
func fileTouchExec(c *exec.Context, args *value.Map) (states.Result, error) {
	path := filepath.Clean(states.Str(args, "name", ""))
	// A link at the name is held to followLink's rule, and the times are
	// set inside the directory that holds what it leads to (DIVERGENCE
	// 5.861): os.Chtimes by path followed any link, at the name or above
	// it.
	real, err := followLink(path)
	if err != nil {
		return states.False(fmt.Sprintf("%s was not touched: %v", path, err)), nil
	}
	root, base, err := openParentTrusted(real)
	if err != nil {
		if isNotExist(err) {
			return fileTouch(c, args)
		}
		return states.False(fmt.Sprintf("%s was not touched: %v", path, err)), nil
	}
	defer root.Close()
	if _, err := root.Lstat(base); err != nil {
		return fileTouch(c, args)
	}
	changes := value.MapOf("file", states.Change(nil, "touched"))
	if c.Test {
		return states.WouldChange(fmt.Sprintf("%s would have its times set to now.", path), changes), nil
	}
	now := time.Now()
	if err := root.Chtimes(base, now, now); err != nil {
		return states.False(fmt.Sprintf("%s could not be touched: %v", path, err)), nil
	}
	return states.Changed(fmt.Sprintf("%s had its times set to now.", path), changes), nil
}
