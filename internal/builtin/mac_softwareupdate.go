package builtin

import (
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/halostat/halostat/internal/exec"
	"github.com/halostat/halostat/internal/signature"
	"github.com/halostat/halostat/internal/states"
	"github.com/halostat/halostat/internal/value"
)

// mac_softwareupdate, SPEC section 15.3's macOS row.
//
// It drives `softwareupdate(8)`. SPEC 15.5 names no state for it, so it
// ships as execution functions; a tree that wants updates applied on a
// schedule reaches them from a `schedule` job or a reactor.
//
// **This module downloads updates and never installs them.** `download`
// and `download_all` run `softwareupdate --download`; `update` and
// `update_all` are registered and refuse, naming this decision as
// halostat's own rather than a limitation of the tool. `softwareupdate
// --install` works fine — installing restarts the machine, can take it
// through a firmware update on the way, and leaves a hub unable to tell
// a converging estate from a bricked node. It is also undemonstrable by
// this project's standard, since nothing can watch an install path
// without a Mac willing to reboot in the middle of its own test suite.
// Downloading is a real mutation, is worth having on its own — the
// payload is local when somebody does apply it — and can be driven.
// Applying is left to whatever owns reboots: an MDM configuration
// profile, or a person. See DIVERGENCE 5.117.
//
// **Three of Salt's functions describe a mechanism macOS removed.**
// `softwareupdate --ignore`, `--reset-ignored` and the per-update ignore
// list were deprecated years ago and are gone from the binary on current
// macOS — `softwareupdate --ignore` now answers "unrecognized option".
// The deferral of updates is an MDM control now (`com.apple.SoftwareUpdate`
// via a configuration profile), not a `softwareupdate` one. `ignore`,
// `list_ignored` and `reset_ignored` are registered so a tree carrying
// them from Salt gets that explanation rather than "unknown function",
// which reads as a typo — the same choice `win_registry`'s absent state
// and `apt_key` make.
//
// **The check schedule is a preference, not a subcommand.** `softwareupdate
// --schedule on|off` is also gone; `--schedule` with no argument still
// reports the state. Writing it means `AutomaticCheckEnabled` under
// `/Library/Preferences/com.apple.SoftwareUpdate`, which is what
// `schedule_enable` does — through the same path `mac_defaults` writes.
func registerMacSoftwareUpdate(r *Registries) {
	recommended := opt("recommended", signature.Bool, false,
		"Only the updates macOS marks Recommended.")

	// Accepted by the refused install functions so a tree carrying them
	// from Salt lands on the explanation rather than on an argument
	// error, which reads as a typo.
	refusedRestart := opt("restart", signature.Bool, false,
		"Accepted so a tree carrying this from Salt reaches the explanation.")

	r.Exec.Add(
		exec.Module{
			Sig: signature.Signature{
				Module: "mac_softwareupdate", Function: "list_available",
				Doc: "Return the available updates as a mapping of label to version. " +
					"This scans Apple's update service unless `no_scan` is set.",
				Params: []signature.Param{
					recommended,
					opt("no_scan", signature.Bool, false, "Use the last scan's results instead of contacting Apple."),
				},
				Returns:   "a mapping of update label to version string",
				TestMode:  signature.TestNotApplicable,
				Platforms: macOnly,
				Section:   "15.3",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) {
				ups, err := macSoftwareUpdateList(c, states.Bool(args, "no_scan", false))
				if err != nil {
					return nil, err
				}
				onlyRec := states.Bool(args, "recommended", false)
				out := value.NewMap(len(ups))
				for _, u := range ups {
					if onlyRec && !u.Recommended {
						continue
					}
					out.Set(u.Label, u.Version)
				}
				return out, nil
			},
		},
		exec.Module{
			Sig: signature.Signature{
				Module: "mac_softwareupdate", Function: "update_available",
				Doc:       "Report whether an update with the given label is available.",
				Params:    []signature.Param{req("name", signature.String, "The update label.")},
				TestMode:  signature.TestNotApplicable,
				Platforms: macOnly,
				Section:   "15.3",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) {
				ups, err := macSoftwareUpdateList(c, false)
				if err != nil {
					return nil, err
				}
				name := states.Str(args, "name", "")
				for _, u := range ups {
					if u.Label == name {
						return true, nil
					}
				}
				return false, nil
			},
		},
		exec.Module{
			Sig: signature.Signature{
				Module: "mac_softwareupdate", Function: "list_downloads",
				Doc:       "Return the labels of updates already downloaded to /Library/Updates.",
				TestMode:  signature.TestNotApplicable,
				Platforms: macOnly,
				Section:   "15.3",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) {
				return macSoftwareUpdateDownloads()
			},
		},
		macSoftwareUpdateDownloadModule("download", []string{"--download"}, recommended, false),
		macSoftwareUpdateDownloadModule("download_all", []string{"--download", "--all"}, recommended, true),
		macSoftwareUpdateInstallRefusedModule("update", "install update <name>",
			opt("name", signature.String, "", "The update label. Accepted so a tree "+
				"carrying this from Salt reaches the explanation."),
			refusedRestart),
		macSoftwareUpdateInstallRefusedModule("update_all", "install every available update",
			opt("recommended", signature.Bool, false, "Accepted so a tree carrying this "+
				"from Salt reaches the explanation."),
			refusedRestart),
		exec.Module{
			Sig: signature.Signature{
				Module: "mac_softwareupdate", Function: "schedule_enabled",
				Doc:       "Report whether macOS is set to check for updates automatically.",
				TestMode:  signature.TestNotApplicable,
				Platforms: macOnly,
				Section:   "15.3",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) {
				return macSoftwareUpdateScheduleEnabled(c)
			},
		},
		exec.Module{
			Sig: signature.Signature{
				Module: "mac_softwareupdate", Function: "schedule_enable",
				Doc: "Turn the automatic update check on or off. This writes " +
					"AutomaticCheckEnabled under /Library/Preferences/com.apple.SoftwareUpdate, " +
					"because `softwareupdate --schedule on|off` is gone from current macOS.",
				Params: []signature.Param{
					req("enabled", signature.Bool, "on or off."),
				},
				Mutates:    true,
				TestMode:   signature.TestReliable,
				Privileges: []string{"root"},
				Platforms:  macOnly,
				Section:    "15.3",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) {
				if c.Test {
					return true, nil
				}
				err := macDefaultsWrite(c, macSoftwareUpdateDomain, "AutomaticCheckEnabled",
					"bool", states.Bool(args, "enabled", false), "")
				return err == nil, err
			},
		},
		macSoftwareUpdateGoneModule("ignore",
			"add an update to the per-update ignore list",
			opt("name", signature.String, "", "The update label. Accepted so a tree "+
				"carrying this from Salt reaches the explanation.")),
		macSoftwareUpdateGoneModule("list_ignored",
			"read the per-update ignore list"),
		macSoftwareUpdateGoneModule("reset_ignored",
			"clear the per-update ignore list"),
	)
}

const macSoftwareUpdateDomain = "/Library/Preferences/com.apple.SoftwareUpdate"

// macSoftwareUpdateGoneModule is a function whose Salt behaviour macOS
// removed. It registers so the name resolves, and answers with why.
func macSoftwareUpdateGoneModule(fn, what string, params ...signature.Param) exec.Module {
	return exec.Module{
		Sig: signature.Signature{
			Module: "mac_softwareupdate", Function: fn,
			Doc: "Refused: this would " + what + ", which `softwareupdate --ignore` did on " +
				"older macOS. That option was removed; deferring updates is an MDM control now.",
			Params:    params,
			TestMode:  signature.TestNotApplicable,
			Platforms: macOnly,
			Section:   "15.3",
		},
		Fn: func(c *exec.Context, args *value.Map) (any, error) {
			return nil, fmt.Errorf(
				"mac_softwareupdate.%s: `softwareupdate --ignore` and `--reset-ignored` were "+
					"removed from macOS; the per-update ignore list is gone. Deferring or "+
					"withholding an update is done through an MDM configuration profile "+
					"(com.apple.SoftwareUpdate) now, which is outside what this module drives",
				fn)
		},
	}
}

// macSoftwareUpdateDownloadModule builds a download function. `all`
// means it takes no label.
//
// There is no `restart` parameter. It existed for the install path, and
// `softwareupdate --download` has nothing to restart for.
func macSoftwareUpdateDownloadModule(fn string, verb []string, recommended signature.Param, all bool) exec.Module {
	params := []signature.Param{}
	if !all {
		params = append(params, req("name", signature.String, "The update label, as `list_available` returns it."))
	} else {
		params = append(params, recommended)
	}

	doc := "Download update <name> without installing it. This module downloads and " +
		"never installs; see `mac_softwareupdate.update` for why."
	if all {
		doc = "Download every available update without installing. This module downloads " +
			"and never installs; see `mac_softwareupdate.update` for why."
	}

	return exec.Module{
		Sig: signature.Signature{
			Module: "mac_softwareupdate", Function: fn,
			Doc:        doc,
			Params:     params,
			Mutates:    true,
			TestMode:   signature.TestReliable,
			Privileges: []string{"root"},
			Platforms:  macOnly,
			Section:    "15.3",
		},
		Fn: func(c *exec.Context, args *value.Map) (any, error) {
			if c.Test {
				return true, nil
			}
			argv := append([]string{"softwareupdate"}, verb...)
			if all {
				if states.Bool(args, "recommended", false) {
					argv = append(argv, "--recommended")
				}
			} else {
				name := states.Str(args, "name", "")
				if name == "" {
					return nil, fmt.Errorf("mac_softwareupdate.%s needs an update label", fn)
				}
				argv = append(argv, name)
			}
			res, err := c.Run(exec.Command{Argv: argv, IgnoreExitCode: true})
			if err != nil {
				return nil, err
			}
			if res.Code != 0 {
				return false, macSoftwareUpdateDownloadFailed(argv, res)
			}
			return true, nil
		},
	}
}

// errMacSoftwareUpdateNeedsOwner is a download `softwareupdate` would
// only make with a password, which this module never has.
//
// # What it looked like before there was a name for it
//
// On the `macos` leg of `fleet.yml` (GitHub's macos-15 arm64 image,
// macOS 15.8.2), `softwareupdate --download "macOS 27.2-26B123"` --
// the major upgrade Apple offers that runner -- sometimes stops to ask
// for a password, reads end of file from the null device every command
// here is given as standard input, and exits non-zero. The same label
// on the same image downloaded cleanly on a re-run minutes later, so
// whether it asks is not a property of the label; what decides it was
// not found (DIVERGENCE 5.656). The download went through `macRun`,
// whose error is the *first line* of stderr then stdout, and that
// line was `Password: Software Update Tool`: the prompt, which has no
// newline, run into the banner every invocation prints first. Whatever
// `softwareupdate` said about why was on the lines after it and was
// thrown away. An operator handed that line has a prompt and the
// tool's own name to go on, and the nearest reading of it -- that
// halostat asked for a password -- is the wrong one.
//
// # Why it is refused rather than answered
//
// `softwareupdate` takes a volume owner's credentials through `--user`
// and `--stdinpass` for exactly this. Supplying them would mean a node
// holding a person's macOS password in pillar to download an OS
// upgrade -- a credential worth far more than the download -- and it
// is the install path's authority, which this module declines for the
// reasons `macSoftwareUpdateInstallRefusedModule` gives. So the answer
// is an error that says what happened and where the download has to
// come from instead, and keeps everything the tool said.
var errMacSoftwareUpdateNeedsOwner = errors.New("softwareupdate asked for a password to download this " +
	"update and was given none. A macOS upgrade on Apple Silicon can need a volume owner's " +
	"credentials even to download, and halostat neither holds nor passes one (--user/--stdinpass); " +
	"download it through an MDM configuration profile or by hand")

// macSoftwareUpdateDownloadFailed is the error for a `--download` that
// exited non-zero. It carries all of the tool's output rather than its
// first line, because the first line is always `softwareupdate`'s own
// banner, or a prompt run into it, and never the reason.
func macSoftwareUpdateDownloadFailed(argv []string, res exec.Result) error {
	said := oneLineOutput(res.Stderr + "\n" + res.Stdout)
	if macSoftwareUpdateAskedForPassword(res) {
		return fmt.Errorf("%s: %w (exit %d; softwareupdate said: %s)",
			strings.Join(argv, " "), errMacSoftwareUpdateNeedsOwner, res.Code, said)
	}
	return fmt.Errorf("%s: exit %d: %s", strings.Join(argv, " "), res.Code, said)
}

// macSoftwareUpdateAskedForPassword is whether the tool printed its
// password prompt. The prompt is `Password:` with no newline after it,
// so it is looked for anywhere in the output rather than as a line.
func macSoftwareUpdateAskedForPassword(res exec.Result) bool {
	return strings.Contains(res.Stderr, "Password:") || strings.Contains(res.Stdout, "Password:")
}

// oneLineOutput is a tool's output with its blank lines dropped and the
// rest joined, bounded so a chatty failure does not become a page.
func oneLineOutput(s string) string {
	var parts []string
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			parts = append(parts, l)
		}
	}
	out := strings.Join(parts, " / ")
	const limit = 1000
	if len(out) > limit {
		out = out[:limit] + " ..."
	}
	if out == "" {
		return "(no output)"
	}
	return out
}

// macSoftwareUpdateInstallRefusedModule is an install function this
// module does not drive, registered so the name resolves and answers
// with why.
//
// # This is halostat's decision, not a macOS limitation
//
// Worth stating in those words, because the three `ignore` refusals
// next to it are the other kind — macOS took those options away and a
// tree calling them cannot have what it asks for from anybody.
// `softwareupdate --install` works. This module declines to run it.
//
// Installing a macOS update restarts the machine, and can take it
// through a firmware update on the way. A configuration management
// agent that can do that has a failure mode no state file expresses:
// the run does not end, the node does not answer, and whether the
// estate is converging or has bricked a machine is not knowable from
// the hub. It is also untestable by this project's own standard — the
// release gate exists to stop a module shipping on a claim nobody
// demonstrated, and nothing can demonstrate an install path without a
// Mac it is willing to reboot mid-suite and a way to watch what happens
// after.
//
// So the mutating surface here is `--download` alone, which is a real
// mutation worth having — it fetches the payload, so the install is a
// local operation whenever it is done — and which can be driven and
// demonstrated. Applying the update is left to the mechanism that owns
// reboots: an MDM configuration profile, or a person.
func macSoftwareUpdateInstallRefusedModule(fn, what string, params ...signature.Param) exec.Module {
	return exec.Module{
		Sig: signature.Signature{
			Module: "mac_softwareupdate", Function: fn,
			Doc: "Refused: this would " + what + ". This module downloads updates and " +
				"never installs them, because installing restarts the machine. Use " +
				"`download`/`download_all` and apply through MDM or by hand.",
			Params:    params,
			TestMode:  signature.TestNotApplicable,
			Platforms: macOnly,
			Section:   "15.3",
		},
		Fn: func(c *exec.Context, args *value.Map) (any, error) {
			return nil, fmt.Errorf(
				"mac_softwareupdate.%s: halostat does not install macOS updates. "+
					"`softwareupdate --install` works -- this is halostat's decision, not a "+
					"macOS limitation. Installing restarts the machine and can take it "+
					"through a firmware update, which is a failure mode no state file "+
					"expresses and which this project cannot demonstrate on any machine it "+
					"has. Download with `mac_softwareupdate.download` or `download_all`, "+
					"which is the half that can be driven, and apply through an MDM "+
					"configuration profile or by hand",
				fn)
		},
	}
}

// softwareUpdateEntry is one row of `softwareupdate --list`.
type softwareUpdateEntry struct {
	Label       string
	Title       string
	Version     string
	Recommended bool
	Action      string
}

// macSoftwareUpdateList runs `softwareupdate --list` and parses it.
func macSoftwareUpdateList(c *exec.Context, noScan bool) ([]softwareUpdateEntry, error) {
	if c.Which("softwareupdate") == "" {
		return nil, fmt.Errorf("mac_softwareupdate: `softwareupdate` was not found")
	}
	argv := []string{"softwareupdate", "--list"}
	if noScan {
		argv = append(argv, "--no-scan")
	}
	res, err := c.Run(exec.Command{Argv: argv, IgnoreExitCode: true})
	if err != nil {
		return nil, err
	}
	// `softwareupdate --list` exits 0 with "No new software available."
	// when there is nothing, and non-zero only on a real failure such as
	// no network. Treat a non-zero exit with no parsed rows as an error.
	entries := parseSoftwareUpdateList(res.Stdout + "\n" + res.Stderr)
	if res.Code != 0 && len(entries) == 0 {
		return nil, fmt.Errorf("softwareupdate --list: %s", firstLine(res.Stderr+res.Stdout))
	}
	return entries, nil
}

// parseSoftwareUpdateList reads the label/detail pairs out of
// `softwareupdate --list` output, in both the label-prefixed form
// current macOS prints and the older bare-star form.
func parseSoftwareUpdateList(out string) []softwareUpdateEntry {
	var entries []softwareUpdateEntry
	lines := strings.Split(out, "\n")
	for i := 0; i < len(lines); i++ {
		line := strings.TrimSpace(lines[i])
		if !strings.HasPrefix(line, "* ") {
			continue
		}
		label := strings.TrimSpace(strings.TrimPrefix(line, "*"))
		label = strings.TrimSpace(strings.TrimPrefix(label, "Label:"))
		e := softwareUpdateEntry{Label: label}
		if i+1 < len(lines) {
			for _, field := range strings.Split(strings.TrimSpace(lines[i+1]), ",") {
				k, v, ok := strings.Cut(field, ":")
				if !ok {
					continue
				}
				k, v = strings.TrimSpace(k), strings.TrimSpace(v)
				switch strings.ToLower(k) {
				case "title":
					e.Title = v
				case "version":
					e.Version = v
				case "recommended":
					e.Recommended = strings.EqualFold(v, "YES")
				case "action":
					e.Action = v
				}
			}
		}
		entries = append(entries, e)
	}
	return entries
}

// macSoftwareUpdateDownloads reads the labels already staged in
// /Library/Updates.
func macSoftwareUpdateDownloads() ([]any, error) {
	b, err := os.ReadFile("/Library/Updates/index.plist")
	if err != nil {
		return []any{}, nil
	}
	return parseUpdatesIndex(b)
}

// parseUpdatesIndex reads the ProductPaths keys out of the
// /Library/Updates index plist.
func parseUpdatesIndex(b []byte) ([]any, error) {
	v, err := parsePlist(b)
	if err != nil {
		return nil, fmt.Errorf("/Library/Updates/index.plist: %w", err)
	}
	m, ok := v.(*value.Map)
	if !ok {
		return []any{}, nil
	}
	pm, ok := func() (*value.Map, bool) { p, _ := m.Get("ProductPaths"); x, ok := p.(*value.Map); return x, ok }()
	if !ok {
		return []any{}, nil
	}
	names := pm.StringKeys()
	sort.Strings(names)
	out := make([]any, len(names))
	for i, n := range names {
		out[i] = n
	}
	return out, nil
}

// macSoftwareUpdateScheduleEnabled parses `softwareupdate --schedule`,
// whose read form still works.
func macSoftwareUpdateScheduleEnabled(c *exec.Context) (bool, error) {
	if c.Which("softwareupdate") == "" {
		return false, fmt.Errorf("mac_softwareupdate: `softwareupdate` was not found")
	}
	res, err := c.Run(exec.Command{Argv: []string{"softwareupdate", "--schedule"}, IgnoreExitCode: true})
	if err != nil {
		return false, err
	}
	if res.Code != 0 {
		return false, fmt.Errorf("softwareupdate --schedule: %s", firstLine(res.Stderr+res.Stdout))
	}
	low := strings.ToLower(res.Stdout)
	switch {
	case strings.Contains(low, "turned on"), strings.Contains(low, " on\n"), strings.HasSuffix(strings.TrimSpace(low), " on"):
		return true, nil
	default:
		return false, nil
	}
}
