package builtin

import (
	"fmt"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/halostat/halostat/internal/exec"
	"github.com/halostat/halostat/internal/signature"
	"github.com/halostat/halostat/internal/states"
	"github.com/halostat/halostat/internal/value"
)

// The language and runtime modules of SPEC section 15.4.
//
// Each wraps a system binary and parses its machine-readable output. No
// language runtime is embedded, and none of these links a library: the
// node inherits the operating system's patching cadence for the tool,
// which is the same argument section 4.2 makes for driving `git` rather
// than linking libgit2.
//
// They share a shape, because a tree uses them the same way: `install`,
// `remove`, `list`, and `version`. Depth beyond that is recorded as a gap
// rather than guessed at.

// langRun runs a language tool.
//
// A missing tool is an error naming the tool and the module, not a
// non-zero exit the caller has to interpret: `pip.install` on a node with
// no pip is a mistake in the tree, and it should read like one.
func langRun(c *exec.Context, tool, cwd string, argv ...string) (exec.Result, error) {
	if c.Which(tool) == "" {
		return exec.Result{}, fmt.Errorf("%s was not found on this node; the %s module drives the system binary",
			tool, tool)
	}
	return c.Run(exec.Command{
		Argv: append([]string{tool}, argv...),
		Dir:  cwd,
	})
}

// langNames reads the list argument key -- `pkgs`, `gems`, `crates`,
// `modules` -- and refuses it if any item could reach the tool as an
// option rather than as a name. It is the only way the functions of these
// modules read a list of names, for the reason pkgValidateName gives.
//
// M-32 of issue #321 put that check into the OS package managers and not
// into these, so `pkgs: ["--registry=https://evil.example", left-pad]`
// made `npm install --global` fetch from an index the tree never named --
// as root, from whoever could write the list -- and gem's `--source=`,
// pip's `--index-url=`, go's `-toolexec=` and cpan's `-j` were the same
// door. DIVERGENCE 5.568.
//
// The rule is pkgValidateName's and not one per ecosystem, for the reason
// it gives there: refusing a leading `-` and whitespace or control
// characters needs no claim about any tool's grammar, and every legitimate
// shape -- pip's `requests[socks]>=2`, npm's `@scope/name@1.0`, go's
// `golang.org/x/tools/cmd/stringer@latest`, composer's `vendor/name:^3.0`,
// cpan's `JSON::PP` -- begins with something else.
func langNames(args *value.Map, key string) ([]string, error) {
	names := states.Strings(args, key)
	if err := pkgValidateNames(names); err != nil {
		return nil, err
	}
	return names, nil
}

// langVersion is the `version` function every one of these modules has.
func langVersion(module, tool string, argv []string, clean func(string) string) exec.Module {
	return exec.Module{
		Sig: signature.Signature{
			Module: module, Function: "version",
			Doc:      "Return the system " + tool + "'s version.",
			TestMode: signature.TestNotApplicable,
			Section:  "15.4",
		},
		Fn: func(c *exec.Context, args *value.Map) (any, error) {
			res, err := langRun(c, tool, "", argv...)
			if err != nil {
				return nil, err
			}
			out := strings.TrimSpace(res.Stdout)
			if out == "" {
				out = strings.TrimSpace(res.Stderr)
			}
			if clean != nil {
				return clean(out), nil
			}
			return out, nil
		},
	}
}

// firstWordAfter pulls the version out of a line such as
// "pip 24.0 from /usr/lib/python3/pip (python 3.11)".
func firstWordAfter(prefix string) func(string) string {
	return func(s string) string {
		s = firstLineOf(s)
		s = strings.TrimSpace(strings.TrimPrefix(s, prefix))
		if i := strings.IndexByte(s, ' '); i > 0 {
			s = s[:i]
		}
		return s
	}
}

func firstLineOf(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

// pkgList is the shape every one of these `list` functions returns: an
// ordered mapping of package name to version, so a state can compare it
// against what a tree asked for without parsing anything twice.
func pkgList(pairs [][2]string) *value.Map {
	sort.Slice(pairs, func(i, j int) bool { return pairs[i][0] < pairs[j][0] })
	m := value.NewMap(len(pairs))
	for _, p := range pairs {
		m.Set(p[0], p[1])
	}
	return m
}

// ---- pip ----

// wouldRun is what a mutating language-manager function answers under
// `--test`.
//
// These functions answer with the tool's own output, which a dry run does
// not have, so the honest answer is the command that was withheld --
// phrased as a prediction rather than a report, because an operator
// scanning a `--test` log for what is about to happen reads a past tense
// as something that already did.
//
// Every one of them declared `TestReliable` and ran the tool anyway:
// `pip install`, `npm install --global`, `cargo install`, `gem install`,
// `go install`, `cpan -i`, `composer require`, `mvn`, and
// `virtualenv <path>` all executed under a dry run. The claim was the
// zero value of TestMode, which is the strongest of the three, so a
// module that never thought about test mode declared the strongest
// promise by saying nothing.
func wouldRun(tool string, argv ...string) any {
	return value.MapOf("would_run", exec.Command{Argv: append([]string{tool}, argv...)}.String())
}

func registerPip(r *Registries) {
	r.Exec.Add(
		langVersion("pip", "pip", []string{"--version"}, firstWordAfter("pip")),
		exec.Module{
			Sig: signature.Signature{
				Module: "pip", Function: "list",
				Doc: "Return the installed packages as a mapping of name to version.",
				Params: []signature.Param{
					opt("bin_env", signature.Path, "", "A virtualenv directory or a pip binary to use instead of the system pip."),
				},
				TestMode: signature.TestNotApplicable,
				Section:  "15.4",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) {
				res, err := pipRun(c, args, "list", "--format=json")
				if err != nil {
					return nil, err
				}
				return parsePipList(res.Stdout)
			},
		},
		exec.Module{
			Sig: signature.Signature{
				Module: "pip", Function: "install",
				Doc: "Install one or more packages.",
				Params: []signature.Param{
					req("pkgs", signature.List, "Package specifiers, such as `requests` or `requests==2.31.0`."),
					opt("bin_env", signature.Path, "", "A virtualenv directory or a pip binary."),
					opt("upgrade", signature.Bool, false, "Pass --upgrade."),
					opt("index_url", signature.String, "", "An alternative index."),
				},
				Mutates:  true,
				TestMode: signature.TestReliable,
				// SPEC 23.5: never granted by a wildcard, and refused unsigned on a
				// node that requires a signature for arbitrary_code. A package's
				// install step runs as root on the node: a setup.py, an npm
				// lifecycle script, a gem's native extension are all code the
				// package's author chose, and `index_url` lets the caller choose the
				// index it comes from. Issue 619 (DIVERGENCE 5.297's second tier).
				ArbitraryCode: true,
				Section:       "15.4",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) {
				pkgs, err := langNames(args, "pkgs")
				if err != nil {
					return nil, err
				}
				argv := []string{"install"}
				if states.Bool(args, "upgrade", false) {
					argv = append(argv, "--upgrade")
				}
				if u := states.Str(args, "index_url", ""); u != "" {
					argv = append(argv, "--index-url", u)
				}
				argv = append(argv, pkgs...)
				if c.Test {
					return wouldRun("pip", argv...), nil
				}
				res, err := pipRun(c, args, argv...)
				if err != nil {
					return nil, err
				}
				return strings.TrimSpace(res.Stdout), nil
			},
		},
		exec.Module{
			Sig: signature.Signature{
				Module: "pip", Function: "uninstall",
				Doc: "Remove one or more packages.",
				Params: []signature.Param{
					req("pkgs", signature.List, "Package names."),
					opt("bin_env", signature.Path, "", "A virtualenv directory or a pip binary."),
				},
				Mutates:  true,
				TestMode: signature.TestReliable,
				Section:  "15.4",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) {
				pkgs, err := langNames(args, "pkgs")
				if err != nil {
					return nil, err
				}
				argv := append([]string{"uninstall", "--yes"}, pkgs...)
				if c.Test {
					return wouldRun("pip", argv...), nil
				}
				res, err := pipRun(c, args, argv...)
				if err != nil {
					return nil, err
				}
				return strings.TrimSpace(res.Stdout), nil
			},
		},
		exec.Module{
			Sig: signature.Signature{
				Module: "pip", Function: "freeze",
				Doc: "Return the installed packages in requirements.txt form.",
				Params: []signature.Param{
					opt("bin_env", signature.Path, "", "A virtualenv directory or a pip binary."),
				},
				TestMode: signature.TestNotApplicable,
				Section:  "15.4",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) {
				res, err := pipRun(c, args, "freeze")
				if err != nil {
					return nil, err
				}
				return linesOf(res.Stdout), nil
			},
		},
	)
}

// pipRun locates pip, honouring bin_env the way Salt trees expect: a
// directory is a virtualenv and its own pip is used, a file is a pip
// binary, and nothing means the system pip.
func pipRun(c *exec.Context, args *value.Map, argv ...string) (exec.Result, error) {
	tool := "pip"
	if env := states.Str(args, "bin_env", ""); env != "" {
		tool = venvPip(env, runtime.GOOS)
	}
	return langRun(c, tool, "", argv...)
}

// venvPip resolves `bin_env` to the pip it names.
//
// `bin_env` is documented as "a virtualenv directory or a pip binary", and the
// directory form built `<env>/bin/pip` unconditionally. **A Windows
// virtualenv puts its executables in `Scripts`, and names them `.exe`**, so on
// Windows the directory form could not work at all -- the whole argument was
// unusable there, on a platform this build otherwise supports.
//
// Found by the conformance case for `pip.installed`, which points `bin_env` at
// a venv it builds and ran on the windows leg for the first time:
//
//	exec: "…\halitecf-lang-…\venv\bin\pip": executable file not found
//
// A separator is not translated either: a caller writing a Windows path is
// joined with `filepath.Join`, which uses the platform's own.
//
// The goos is a parameter rather than read from `runtime` so that both
// branches can be tested on one machine. Every other way of checking this
// would have needed a Windows box, and the branch that was wrong is exactly
// the one nobody could run.
func venvPip(env, goos string) string {
	trimmed := strings.TrimRight(env, `/\`)
	base := filepath.Base(trimmed)
	// Already a pip, whatever its directory: `…/bin/pip`, `…/pip3`, or on
	// Windows `…\Scripts\pip.exe`.
	if base == "pip" || base == "pip3" || base == "pip.exe" || base == "pip3.exe" {
		return env
	}
	if goos == "windows" {
		return filepath.Join(trimmed, "Scripts", "pip.exe")
	}
	return filepath.Join(trimmed, "bin", "pip")
}

// parsePipList reads `pip list --format=json`.
func parsePipList(out string) (*value.Map, error) {
	v, err := value.DecodeJSON([]byte(strings.TrimSpace(out)))
	if err != nil {
		return nil, fmt.Errorf("pip list did not return JSON: %w", err)
	}
	list, ok := v.([]any)
	if !ok {
		return nil, fmt.Errorf("pip list returned %s, expected a list", value.TypeName(v))
	}
	pairs := make([][2]string, 0, len(list))
	for _, item := range list {
		m, ok := item.(*value.Map)
		if !ok {
			continue
		}
		name, _ := m.Get("name")
		version, _ := m.Get("version")
		pairs = append(pairs, [2]string{value.KeyString(name), value.KeyString(version)})
	}
	return pkgList(pairs), nil
}

func linesOf(s string) []any {
	var out []any
	for _, ln := range strings.Split(strings.TrimSpace(s), "\n") {
		if ln = strings.TrimSpace(ln); ln != "" {
			out = append(out, ln)
		}
	}
	if out == nil {
		return []any{}
	}
	return out
}
