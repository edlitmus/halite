package builtin

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/halostat/halostat/internal/exec"
	"github.com/halostat/halostat/internal/signature"
	"github.com/halostat/halostat/internal/states"
	"github.com/halostat/halostat/internal/value"
)

// registerPro installs the `pro` module of SPEC 15.3's Debian/Ubuntu row:
// "Ubuntu Pro attach, FIPS enablement, USG". It drives Canonical's own
// `pro` client (`ubuntu-advantage-tools`) rather than a certificate or a
// grain, because attachment, entitlement and per-service state all live
// behind that one binary and nowhere else — there is no file to read
// that says what a contract entitles a host to.
//
// # What this settles, and what it does not
//
// plan.md §7 item 11 answers the design question this module existed to
// close: a Pro-enabled FIPS node and a `GOFIPS140` build are two separate
// claims, and `doctor`'s FIPS check (internal/doctor/fips.go) already
// says so by name. This module is where an operator — or a state, through
// `module.run` — asks the first claim directly: `pro.status`'s `services`
// entry for `fips`/`fips-updates` is the node's own attachment answering
// for itself, rather than a grain inferring it from a kernel file that
// two different channels can both satisfy.
//
// # What is demonstrated, and what is not
//
// `pro status`, `pro api <endpoint>` and `pro --version` need no
// privilege and change nothing, and this build's own development host is
// itself Ubuntu Pro-attached — `pro.status`, `pro.is_attached` and
// `pro.version` were run against it for real, and `TestLiveProReadsTheRealClient`
// runs them again in the ordinary suite. `pro.enable` and `pro.disable`
// were then driven by hand on the same host, toggling `usg` off and back
// (an audit tool, not a security control — entitled on every tier and
// safe to flip either way), confirmed against a real `pro status` after
// each step: `TestLiveProEnableAndDisable`, gated on root and
// `HALOSTAT_SYSTEM_LIVE`. `pro.attach` and `pro.detach` are written to the
// client's own documented `--format json` argument grammar and pinned by
// a unit test, but neither has been run — detaching this host loses its
// subscription until someone reattaches it with the original contract
// token, which only an operator holds, not this suite. See
// `internal/builtin/evidence.go`'s note for exactly what that leaves
// open, and why no CI leg can make even the demonstrated half
// decay-proof the way the macOS row's `macos` leg does.
//
// # Why Ubuntu rather than Linux
//
// `pro` ships only on Ubuntu; Debian does not package
// `ubuntu-advantage-tools` at all. The signature narrows to `debianOnly`
// (a `GOOS` check, same as `dpkg`'s) because that is the axis a
// signature has, and every function then asks whether the tool is
// actually on the node — the refusal names `pro`, not the platform.
func registerPro(r *Registries) {
	services := req("services", signature.List, "The Ubuntu Pro service name(s), such as `esm-infra`, `fips` or `usg`.")

	r.Exec.Add(
		exec.Module{
			Sig: signature.Signature{
				Module: "pro", Function: "version",
				Doc:       "Return the installed `pro` client's version.",
				TestMode:  signature.TestNotApplicable,
				Platforms: debianOnly,
				Section:   "15.3",
			},
			Fn: proVersionFn,
		},
		exec.Module{
			Sig: signature.Signature{
				Module: "pro", Function: "status",
				Doc: "Return this node's Ubuntu Pro status: whether it is attached, its contract, " +
					"and every service's entitlement and state.",
				TestMode:  signature.TestNotApplicable,
				Platforms: debianOnly,
				Section:   "15.3",
			},
			Fn: proStatusFn,
		},
		exec.Module{
			Sig: signature.Signature{
				Module: "pro", Function: "is_attached",
				Doc:       "Report whether this node is attached to an Ubuntu Pro subscription.",
				TestMode:  signature.TestNotApplicable,
				Platforms: debianOnly,
				Section:   "15.3",
			},
			Fn: proIsAttachedFn,
		},
		exec.Module{
			Sig: signature.Signature{
				Module: "pro", Function: "attach",
				Doc: "Attach this node to an Ubuntu Pro subscription with a contract token from " +
					"https://ubuntu.com/pro/dashboard.",
				Params: []signature.Param{
					req("token", signature.String, "The contract token."),
					opt("no_auto_enable", signature.Bool, false,
						"Do not enable the subscription's recommended services automatically."),
				},
				Mutates:    true,
				TestMode:   signature.TestUnreliable,
				Privileges: []string{"root"},
				Platforms:  debianOnly,
				Section:    "15.3",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) {
				return proRun(c, proAttachArgv(args))
			},
		},
		exec.Module{
			Sig: signature.Signature{
				Module: "pro", Function: "detach",
				Doc:        "Detach this node from its Ubuntu Pro subscription.",
				Mutates:    true,
				TestMode:   signature.TestUnreliable,
				Privileges: []string{"root"},
				Platforms:  debianOnly,
				Section:    "15.3",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) {
				return proRun(c, proDetachArgv())
			},
		},
		exec.Module{
			Sig: signature.Signature{
				Module: "pro", Function: "enable",
				Doc: "Enable one or more Ubuntu Pro services on this node, such as `fips`, " +
					"`esm-infra` or `usg`.",
				Params: []signature.Param{
					services,
					opt("variant", signature.String, "", "The variant to use when enabling the service."),
					opt("access_only", signature.Bool, false,
						"Do not auto-install packages. Valid for cc-eal, cis and realtime-kernel."),
					opt("beta", signature.Bool, false, "Allow a beta service to be enabled."),
				},
				Mutates:    true,
				TestMode:   signature.TestUnreliable,
				Privileges: []string{"root"},
				Platforms:  debianOnly,
				Section:    "15.3",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) {
				return proRun(c, proEnableArgv(args))
			},
		},
		exec.Module{
			Sig: signature.Signature{
				Module: "pro", Function: "disable",
				Doc: "Disable one or more Ubuntu Pro services on this node.",
				Params: []signature.Param{
					services,
					opt("purge", signature.Bool, false,
						"Also remove or downgrade the packages the service installed. Experimental."),
				},
				Mutates:    true,
				TestMode:   signature.TestUnreliable,
				Privileges: []string{"root"},
				Platforms:  debianOnly,
				Section:    "15.3",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) {
				return proRun(c, proDisableArgv(args))
			},
		},
	)
}

// proToolPresent refuses by the tool's own name, the way `dpkg`'s
// functions do, rather than by the platform: a Debian node genuinely has
// no `pro` to be missing, and that is a different fact from "this is not
// Ubuntu".
func proToolPresent(c *exec.Context) error {
	if c.Which("pro") == "" {
		return errors.New(
			"this node has no `pro`; ubuntu-advantage-tools ships on Ubuntu and Debian does not package it")
	}
	return nil
}

func proVersionFn(c *exec.Context, args *value.Map) (any, error) {
	if err := proToolPresent(c); err != nil {
		return nil, err
	}
	res, err := c.Run(exec.Command{Argv: []string{"pro", "--version"}})
	if err != nil {
		return nil, fmt.Errorf("`pro --version` could not be run on this node: %w", err)
	}
	return strings.TrimSpace(res.Stdout), nil
}

// proStatusFn returns `pro status --format json` as-is, lifted into the
// value model rather than narrowed to a handful of named fields: the
// document nests contract, account and per-service detail SPEC 15.3
// names no fixed shape for, and a caller after one field reaches it the
// same way `pillar.get`'s callers reach into pillar, with a colon path.
func proStatusFn(c *exec.Context, args *value.Map) (any, error) {
	doc, _, err := proStatus(c)
	if err != nil {
		return nil, err
	}
	return value.FromJSON(doc), nil
}

// proStatus runs `pro status --format json` and returns both the decoded
// document and its raw bytes, so a caller that only wants one field (the
// enable/disable diff below) does not pay for the whole value-model
// conversion.
//
// # A failure is on stdout, not stderr
//
// When `pro status --format json` fails it exits 1, writes nothing at
// all to stderr, and puts its reason on stdout as the same JSON envelope
// a success uses, with `result: "failure"` and an `errors` list. This was
// captured on a GitHub ubuntu-24.04 runner (client 38ubuntu0~24.04) on
// 2026-11-11, when the runner could not resolve contracts.canonical.com
// and an unattached client asks that server for its service list on
// every call: 367 bytes on stdout, 0 on stderr, exit 1 (DIVERGENCE 5.654).
//
// This used to let the runner fail the command on its exit code, and the
// runner's error carries the first line of stderr -- which here is
// empty. The operator got "exited 1:" and nothing after the colon, while
// the client had said exactly what was wrong one stream over. So the
// exit code is not allowed to end the read: stdout is read first, and
// the client's own envelope is what the error says.
func proStatus(c *exec.Context) (map[string]any, string, error) {
	if err := proToolPresent(c); err != nil {
		return nil, "", err
	}
	argv := []string{"pro", "status", "--format", "json"}
	res, err := c.Run(exec.Command{Argv: argv, IgnoreExitCode: true})
	if err != nil {
		return nil, "", fmt.Errorf("`pro status` could not be run on this node: %w", err)
	}
	out := strings.TrimSpace(res.Stdout)
	if out == "" {
		// Not seen from a real client. If it ever happens, stderr is
		// all there is, so all of it is said rather than its first line.
		if res.Code != 0 {
			return nil, "", fmt.Errorf("`pro status --format json` exited %d with no output: %s",
				res.Code, strings.TrimSpace(res.Stderr))
		}
		return nil, "", fmt.Errorf("`pro status --format json` produced no output; expected JSON")
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		return nil, "", fmt.Errorf("`pro status --format json` exited %d and its output did not parse: %w",
			res.Code, err)
	}
	if result, _ := doc["result"].(string); res.Code != 0 || result != "success" {
		return nil, "", proFailure(argv, res.Code, doc)
	}
	return doc, out, nil
}

// proClientError is the `pro` client's own refusal, read from the
// `errors` list of its JSON envelope. It is a type rather than a string
// so a caller can tell one refusal from another by the client's own
// `message_code` -- the live test does, to tell a runner that cannot
// reach Canonical (`connectivity-error`) from a module that misread a
// working client -- without matching on English.
type proClientError struct {
	Command string
	Code    int
	Errors  []proClientMessage
}

// proClientMessage is one entry of the envelope's `errors` list, with
// the field names the client uses.
type proClientMessage struct {
	Message     string
	MessageCode string
}

func (e *proClientError) Error() string {
	var parts []string
	for _, m := range e.Errors {
		// The client's message spans lines ("Failed to connect to …\n
		// [Errno -3] …"), and the second line is the cause; folded
		// rather than cut, which is the mistake this type exists to undo.
		msg := strings.Join(strings.Fields(strings.ReplaceAll(m.Message, "\n", " ")), " ")
		if m.MessageCode != "" {
			msg = m.MessageCode + ": " + msg
		}
		parts = append(parts, msg)
	}
	if len(parts) == 0 {
		parts = append(parts, "the client reported failure and gave no reason")
	}
	return fmt.Sprintf("`%s` exited %d: %s", e.Command, e.Code, strings.Join(parts, "; "))
}

// HasCode reports whether the client gave this `message_code`.
func (e *proClientError) HasCode(code string) bool {
	for _, m := range e.Errors {
		if m.MessageCode == code {
			return true
		}
	}
	return false
}

func proFailure(argv []string, code int, doc map[string]any) *proClientError {
	e := &proClientError{Command: exec.Command{Argv: argv}.String(), Code: code}
	list, _ := doc["errors"].([]any)
	for _, item := range list {
		m, _ := item.(map[string]any)
		msg, _ := m["message"].(string)
		mc, _ := m["message_code"].(string)
		e.Errors = append(e.Errors, proClientMessage{Message: msg, MessageCode: mc})
	}
	return e
}

// proIsAttachedFn asks the client's own API rather than re-deriving the
// answer from `pro status`'s `attached` field: `u.pro.status.is_attached.v1`
// is the endpoint the client documents for exactly this question, and it
// is one field to trust rather than a whole status document to parse for
// one boolean.
func proIsAttachedFn(c *exec.Context, args *value.Map) (any, error) {
	if err := proToolPresent(c); err != nil {
		return nil, err
	}
	res, err := c.Run(exec.Command{Argv: []string{"pro", "api", "u.pro.status.is_attached.v1"}})
	if err != nil {
		return nil, fmt.Errorf("`pro api u.pro.status.is_attached.v1` could not be run on this node: %w", err)
	}
	attached, err := proParseIsAttached(res.Stdout)
	if err != nil {
		return nil, err
	}
	return attached, nil
}

// proAPIEnvelope is the common wrapper every `pro api` and `--format
// json` response carries, captured from a real `pro api
// u.pro.status.is_attached.v1` and a real `pro status --format json` on
// this build's own Ubuntu Pro-attached development host, both against
// client version 37.2ubuntu~24.04.1.
type proAPIEnvelope struct {
	Result string `json:"result"`
	Errors []any  `json:"errors"`
}

func proParseIsAttached(out string) (bool, error) {
	out = strings.TrimSpace(out)
	if out == "" {
		return false, fmt.Errorf("`pro api u.pro.status.is_attached.v1` produced no output; expected JSON")
	}
	var doc struct {
		proAPIEnvelope
		Data struct {
			Attributes struct {
				IsAttached bool `json:"is_attached"`
			} `json:"attributes"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		return false, fmt.Errorf("`pro api u.pro.status.is_attached.v1`'s output did not parse: %w", err)
	}
	if doc.Result != "success" {
		return false, fmt.Errorf("`pro api u.pro.status.is_attached.v1` did not succeed: %v", doc.Errors)
	}
	return doc.Data.Attributes.IsAttached, nil
}

// ---- the mutating half: argument vectors pinned by a test, and never run ----

// proAttachArgv builds `pro attach`'s argument vector. `--assume-yes` is
// not one of its flags — `pro attach --help` does not list it, unlike
// every other mutating subcommand here, because attach's own prompt is
// the browser flow a bare token skips.
func proAttachArgv(args *value.Map) []string {
	argv := []string{"pro", "attach", "--format", "json"}
	if states.Bool(args, "no_auto_enable", false) {
		argv = append(argv, "--no-auto-enable")
	}
	if token := states.Str(args, "token", ""); token != "" {
		argv = append(argv, token)
	}
	return argv
}

func proDetachArgv() []string {
	return []string{"pro", "detach", "--format", "json", "--assume-yes"}
}

func proEnableArgv(args *value.Map) []string {
	argv := []string{"pro", "enable", "--format", "json", "--assume-yes"}
	if states.Bool(args, "access_only", false) {
		argv = append(argv, "--access-only")
	}
	if states.Bool(args, "beta", false) {
		argv = append(argv, "--beta")
	}
	if variant := states.Str(args, "variant", ""); variant != "" {
		argv = append(argv, "--variant", variant)
	}
	return append(argv, states.Strings(args, "services")...)
}

func proDisableArgv(args *value.Map) []string {
	argv := []string{"pro", "disable", "--format", "json", "--assume-yes"}
	if states.Bool(args, "purge", false) {
		argv = append(argv, "--purge")
	}
	return append(argv, states.Strings(args, "services")...)
}

// proRun runs one of the mutating subcommands and reads its `--format
// json` envelope. Never exercised against a real client — see the
// package comment — so a caller gets exactly what the client's JSON
// said, with no attempt to translate `errors` into anything friendlier
// than the client's own words.
//
// # Under a dry run it runs nothing
//
// All four callers declare TestUnreliable, and for a long time that was
// read as licence: a direct `pro.detach` exec call with `--test` set
// detached the node, and with it the subscription only the original
// contract token can restore. Inside a state run `module.run` answers
// for test mode before it reaches here, which is why nobody saw it; a
// direct call has no such guard.
//
// They stay unreliable rather than becoming reliable, because what
// `pro enable` would change -- which packages, whether a reboot is owed,
// what `fips` drags in -- is decided by the client and the contract, and
// nothing here has watched a prediction of it come true. So the answer
// says which command would run and claims nothing about its effect.
// That is the documented meaning of `unreliable` ("cannot honestly
// predict"); the other meaning DIVERGENCE records it carrying, "acts
// anyway", is the one these must not have.
func proRun(c *exec.Context, argv []string) (any, error) {
	if err := proToolPresent(c); err != nil {
		return nil, err
	}
	// Every message below names the command, and an error travels: into
	// the job's return, the job cache, the event bus and any returner.
	// So the command is shown redacted on every path, not only the dry
	// run's, and the client's own words are scrubbed of the token too,
	// since nothing here has seen what `pro attach` prints about a token
	// it refuses (GHSA-cgg8-h9pj-fq34, DIVERGENCE 5.687).
	shown := exec.Command{Argv: proRedact(argv)}.String()
	scrub := proScrubber(argv)
	if c.Test {
		return fmt.Sprintf("`%s` would be run; what it would change is the client's to decide, "+
			"so nothing was run and no change is predicted", shown), nil
	}
	res, err := c.Run(exec.Command{Argv: argv, IgnoreExitCode: true})
	if err != nil {
		return nil, fmt.Errorf("`%s` could not be run on this node: %s", shown, scrub(err.Error()))
	}
	out := strings.TrimSpace(res.Stdout)
	if out == "" {
		return nil, fmt.Errorf("`%s` exited %d with no output: %s",
			shown, res.Code, scrub(strings.TrimSpace(firstLine(res.Stderr))))
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		return nil, fmt.Errorf("`%s`'s output did not parse: %s", shown, scrub(err.Error()))
	}
	if result, _ := doc["result"].(string); result != "success" {
		return nil, fmt.Errorf("`%s` did not succeed: %s", shown, scrub(fmt.Sprint(doc["errors"])))
	}
	return value.FromJSON(doc), nil
}

// proScrubber replaces, in text the client produced, each argument that
// proRedact hides. A command with nothing hidden is passed through.
func proScrubber(argv []string) func(string) string {
	redacted := proRedact(argv)
	var pairs []string
	for i := range argv {
		if redacted[i] != argv[i] && argv[i] != "" {
			pairs = append(pairs, argv[i], redacted[i])
		}
	}
	if len(pairs) == 0 {
		return func(s string) string { return s }
	}
	return strings.NewReplacer(pairs...).Replace
}

// proRedact hides `pro attach`'s contract token, which is the one
// positional argument attach takes. A dry run's answer is printed and
// logged, and the token is a credential.
func proRedact(argv []string) []string {
	out := append([]string(nil), argv...)
	if len(out) < 2 || out[1] != "attach" {
		return out
	}
	for i := 2; i < len(out); i++ {
		if out[i] != "json" && !strings.HasPrefix(out[i], "-") {
			out[i] = "<token>"
		}
	}
	return out
}
