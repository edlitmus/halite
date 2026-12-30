package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/cli"
)

// See cmd/halostat-node/cli_test.go: the CLI is tested by re-executing this
// test binary rather than by building the real one, so it works where the
// Go toolchain is not reachable.
const reexec = "HALOSTAT_TEST_REEXEC"

// operatorTimeoutEnv cuts the operator client's per-request timeout in a
// re-executed command, so that a test can hold an orchestration longer
// than every request without waiting thirty seconds. It is read here, in
// the test binary, and nowhere in the real one.
const operatorTimeoutEnv = "HALOSTAT_TEST_OPERATOR_TIMEOUT"

func TestMain(m *testing.M) {
	if os.Getenv(reexec) != "" {
		if v := os.Getenv(operatorTimeoutEnv); v != "" {
			d, err := time.ParseDuration(v)
			if err != nil {
				panic(err)
			}
			operatorTimeout = d
		}
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

type result struct {
	stdout string
	stderr string
	code   int
}

func run(t *testing.T, args ...string) result {
	t.Helper()
	cmd := exec.Command(os.Args[0], args...)
	cmd.Env = append(os.Environ(), reexec+"=1")
	var out, errb strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatalf("%v: %v", args, err)
	}
	return result{out.String(), errb.String(), code}
}

func salttree(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(root, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestVersionAndUnknownSubcommand(t *testing.T) {
	if got := run(t, "version"); got.code != 0 || !strings.HasPrefix(got.stdout, "halostat-hub ") {
		t.Errorf("version = %+v", got)
	}
	// The exit status of a typo is TestUnknownSubcommandIsUsageNotSuccess's
	// business; this one holds the message.
	if got := run(t, "nosuchthing"); got.code == 0 || !strings.Contains(got.stderr, "unknown subcommand") {
		t.Errorf("unknown subcommand = %+v", got)
	}
	// The subcommands named in the usage but not built must say so,
	// rather than fail as typos. Either a phase they are waiting for or
	// a plain "not built": a feature whose phase came and went without
	// it is not in a later phase.
	for _, sub := range []string{"files"} {
		got := run(t, sub)
		if got.code == 0 ||
			(!strings.Contains(got.stderr, "phase") && !strings.Contains(got.stderr, "not built")) {
			t.Errorf("%s = %+v", sub, got)
		}
	}
	// `keys rotate-ca` answered "unknown subcommand", then "not built"
	// (DIVERGENCE 5.739.1). Built now, bare it describes its phases, and
	// neither that nor a phase it does not have opens the hub: the pki
	// directory it was pointed at is not created.
	pkiDir := filepath.Join(t.TempDir(), "pki")
	for _, argv := range [][]string{{"keys", "rotate-ca"}, {"keys", "rotate-ca", "rewind"}} {
		got := run(t, append(argv, "--pki-dir", pkiDir)...)
		if got.code != cli.ExitUsage || !strings.Contains(got.stderr, "keys rotate-ca begin") ||
			strings.Contains(got.stderr, "not built") {
			t.Errorf("%v = %+v", argv, got)
		}
	}
	if _, err := os.Stat(pkiDir); !os.IsNotExist(err) {
		t.Errorf("keys rotate-ca opened the hub before refusing: %s exists (%v)", pkiDir, err)
	}
	// `ssh` is built now. Bare, it describes itself and exits non-zero,
	// because a call with no target and no function is a mistake.
	if got := run(t, "ssh"); got.code == 0 || !strings.Contains(got.stderr, "no agent") {
		t.Errorf("ssh = %+v", got)
	}

	// `runner` and `orch` are built. Bare, each describes itself and
	// exits cli.ExitUsage, because a call with no function or subcommand
	// is a mistake, not a request for nothing. This wanted 2, which is
	// what a usage error conventionally exits and what a state run means
	// by "converged" (DIVERGENCE 5.198).
	if got := run(t, "runner"); got.code != cli.ExitUsage || !strings.Contains(got.stderr, "module.function") {
		t.Errorf("runner = %+v", got)
	}
	if got := run(t, "orch"); got.code != cli.ExitUsage || !strings.Contains(got.stderr, "orch run") {
		t.Errorf("orch = %+v", got)
	}
}

// TestUnknownSubcommandIsUsageNotSuccess is cmd/halostat-node's test of
// the same name, for this binary and for each of its dispatchers that a
// test can reach. They all exited 2, which a state run means as
// "converged"; halostat-node moved to cli.ExitUsage in DIVERGENCE 5.198 and
// this program kept 2 until its sites were read one by one.
//
// Every row is one that needs no configuration and no key material.
// `keys <typo>`, `keys token <typo>` and `jobs <typo>` open the hub
// before they look at the subcommand, so on a machine with no hub they
// report the missing hub and exit 1, and they are not rows.
func TestUnknownSubcommandIsUsageNotSuccess(t *testing.T) {
	for _, argv := range [][]string{
		{},
		{"nosuchthing"},
		{"event"},
		{"event", "nosuchthing"},
		{"extensions"},
		{"extensions", "run"},
		{"extensions", "verify"},
		{"extensions", "run", "/nonexistent/extension"},
		{"extensions", "verify", "/nonexistent/extension"},
		{"extensions", "verify", "/bin/sh", "--timeout", "soon"},
		{"keys"},
		{"keys", "token"},
		{"keys", "operator"},
		{"keys", "signer"},
		{"orch"},
		{"orch", "nosuchthing"},
		{"jobs"},
		{"policy"},
		{"ssh"},
		{"ssh", "onlyatarget"},
		{"runner"},
	} {
		got := run(t, argv...)
		if got.code != cli.ExitUsage {
			t.Errorf("%q: exit = %d, want %d (stderr %q)", argv, got.code, cli.ExitUsage, got.stderr)
		}
		if got.stderr == "" {
			t.Errorf("%q: said nothing on stderr", argv)
		}
		if got.stdout != "" {
			t.Errorf("%q: wrote %q to stdout, which a pipeline would take for data", argv, got.stdout)
		}
	}

	// Asked for, help is an answer. `event help` and `policy help` exited
	// 2 along with the bare command; they exit 0 now, as `keys help` and
	// `jobs help` already did.
	for _, argv := range [][]string{
		{"help"}, {"event", "help"}, {"policy", "help"}, {"keys", "help"},
		{"jobs", "help"}, {"extensions", "help"},
	} {
		if got := run(t, argv...); got.code != 0 || got.stdout == "" {
			t.Errorf("%q = %+v", argv, got)
		}
	}
}

// TestMigrateFailOnLevels is the gate documented in
// docs/migrating-from-salt.md. A tree with a review finding and no
// blocking one passes the default gate and fails the stricter one.
func TestMigrateFailOnLevels(t *testing.T) {
	tree := salttree(t, map[string]string{
		"top.sls": "base:\n  '*':\n    - web\n",
		// `yes` is a YAML 1.1 boolean, which is a review finding: the
		// tree compiles and the value may not be what was written. An
		// unquoted mode would be blocking, since compilation refuses it.
		"web.sls": "nginx:\n  service.running:\n    - enable: yes\n",
	})

	got := run(t, "migrate", tree)
	if got.code != 0 {
		t.Errorf("a review finding should pass the default gate: %+v", got)
	}
	if !strings.Contains(got.stdout, "REVIEW") {
		t.Errorf("the report should carry the finding: %s", got.stdout)
	}

	if got := run(t, "migrate", tree, "--fail-on", "review"); got.code != 1 {
		t.Errorf("--fail-on review should fail here: %+v", got)
	}
	if got := run(t, "migrate", tree, "--fail-on", "note"); got.code != 1 {
		t.Errorf("--fail-on note should fail here: %+v", got)
	}

	// A level that is not a level is refused. Falling through to the
	// default means a pipeline asking for a stricter gate silently gets
	// a looser one.
	got = run(t, "migrate", tree, "--fail-on", "reveiw")
	if got.code != 1 || !strings.Contains(got.stderr, "not a level") {
		t.Errorf("a misspelled level should be refused by name: %+v", got)
	}
}

func TestMigrateCleanTreeAndJSON(t *testing.T) {
	tree := salttree(t, map[string]string{
		"top.sls": "base:\n  '*':\n    - web\n",
		"web.sls": "/etc/motd:\n  file.managed:\n    - mode: '0644'\n",
	})

	got := run(t, "migrate", tree)
	if got.code != 0 {
		t.Errorf("a clean tree should pass: %+v", got)
	}

	got = run(t, "migrate", tree, "--out", "json")
	if got.code != 0 || !json.Valid([]byte(got.stdout)) {
		t.Errorf("json report = %+v", got)
	}
}

func TestMigrateNeedsATree(t *testing.T) {
	if got := run(t, "migrate"); got.code == 0 {
		t.Errorf("migrate with no tree should fail: %+v", got)
	}
	if got := run(t, "migrate", filepath.Join(t.TempDir(), "absent")); got.code == 0 {
		t.Errorf("migrate on a missing tree should fail: %+v", got)
	}
}

// TestCommandMatrixIsTrue is the halostat-hub half of the check in
// cmd/halostat-node. Every row the matrix presents as working must work,
// and every row it presents as arriving in a later phase must say so
// rather than being an unknown subcommand — a matrix that promises
// `halostat-hub keys accept` in phase 2 is wrong if the binary has never
// heard of `keys`.
func TestCommandMatrixIsTrue(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "docs", "command-reference.md"))
	if err != nil {
		t.Fatal(err)
	}
	tree := salttree(t, map[string]string{
		"top.sls": "base:\n  '*':\n    - web\n",
		"web.sls": "a:\n  cmd.run:\n    - name: /bin/echo\n",
	})

	works, phased := 0, 0
	for _, row := range strings.Split(string(data), "\n") {
		cells := matrixRow(row)
		if len(cells) < 3 {
			continue
		}
		// Only what is inside the first pair of backticks. Trimming
		// the cell instead let trailing prose — "`halostat-hub metrics`
		// (the hub's own exposition)" — become part of the command, so
		// the row was checked against a subcommand nobody had written.
		command := strings.Fields(backticked(cells[1]))
		if len(command) < 2 || command[0] != "halostat-hub" {
			continue
		}
		status := cells[2]

		args := []string{command[1]}
		switch command[1] {
		case "migrate", "lint":
			args = append(args, tree)
		case "serve", "run":
			// Asked what they are rather than run: one opens a
			// listener and creates an enrollment CA, and the other
			// dispatches a job to the fleet.
			args = append(args, "--help")
		case "ssh":
			// Asked what it is rather than run: it would reach for a
			// roster and open ssh connections to whatever is in it.
			args = append(args, "--help")
		case "runner":
			// `runner doc` reads the inventory out of this binary
			// without a hub, and the phase it prints is exactly what
			// the row claims. Calling the runner itself would need an
			// operator certificate and a listening hub.
			if len(command) > 2 {
				args = append(args, "doc", command[2])
			} else {
				args = append(args, "list")
			}
		}
		got := run(t, args...)
		output := got.stdout + got.stderr

		switch {
		case status == "works":
			works++
			if strings.Contains(output, "unknown subcommand") {
				t.Errorf("the matrix presents `%s` as working: %s",
					strings.Join(command, " "), strings.TrimSpace(output))
			}
		case strings.HasPrefix(status, "phase"), status == "not built":
			phased++
			// The binary must know the name and say why it does not
			// work, rather than reporting it as a typo.
			if strings.Contains(output, "unknown subcommand") {
				t.Errorf("the matrix promises `%s` (%s), and the binary has never heard of it",
					strings.Join(command, " "), status)
			}
			// "not built" is a status in its own right. A feature whose
			// phase has come and gone without it is not in a later
			// phase, and saying it is would be a promise nobody made.
			said := strings.ToLower(output)
			if !strings.Contains(said, "phase") && !strings.Contains(said, "not built") {
				t.Errorf("`%s` should say why it does not work: %s",
					strings.Join(command, " "), strings.TrimSpace(output))
			}
		}
	}
	if works == 0 || phased == 0 {
		t.Errorf("checked %d working and %d phased rows; this test has stopped checking something", works, phased)
	}
	t.Logf("checked %d working and %d phased halostat-hub commands", works, phased)
}

func matrixRow(line string) []string {
	line = strings.TrimSpace(line)
	if !strings.HasPrefix(line, "|") || strings.HasPrefix(line, "|---") {
		return nil
	}
	var cells []string
	for _, c := range strings.Split(strings.Trim(line, "|"), "|") {
		cells = append(cells, strings.TrimSpace(c))
	}
	return cells
}

// TestLintDecryptsAndRedacts. `lint` renders, and rendering a
// `#!yaml|gpg` file decrypts, so this program holds a secret even though
// it never applies a state. It had no redactor at all, and no gpg
// settings either — so a file the node renders perfectly well was
// reported as unrenderable whenever the keyring was not the one in the
// environment.
func TestLintDecryptsAndRedacts(t *testing.T) {
	if _, err := exec.LookPath("gpg"); err != nil {
		t.Skip("no gpg on PATH; SPEC 12.6 drives the system binary")
	}
	const secret = "s3cret-value-from-the-pillar"

	home, gpg := throwawayKeyring(t)

	indented := armoredFor(t, gpg, secret, "    ")

	dir := t.TempDir()
	// `on:` gives the renderer something to warn about, so the run has
	// output for a secret to hide in.
	sls := filepath.Join(dir, "secrets.sls")
	if err := os.WriteFile(sls, []byte("#!yaml|gpg\non: yes\ntoken: |\n    "+indented+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(dir, "hub.yaml")
	if err := os.WriteFile(cfg, []byte("gpg_home: "+home+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	got := run(t, "lint", sls, "--config", cfg)
	all := got.stdout + got.stderr
	if strings.Contains(all, secret) {
		t.Errorf("the decrypted value reached lint's output:\n%s", all)
	}
	// The file renders, which is what proves the gpg settings were read:
	// without them the keyring is not found and this reports a failure.
	if !strings.Contains(all, "renders and parses") {
		t.Errorf("the file should render with the configured keyring:\n%s", all)
	}
}

// `runner list` answers from the build rather than from the hub, so an
// operator who cannot reach the hub can still find out what exists —
// and a pending runner has to say when it arrives, or the list reads as
// though everything works.
func TestRunnerListShowsBuiltAndPendingAlike(t *testing.T) {
	got := run(t, "runner", "list")
	if got.code != 0 {
		t.Fatalf("runner list = %+v", got)
	}
	for _, want := range []string{"manage.up", "jobs.lookup_jid", "state.orchestrate", "queue.insert"} {
		if !strings.Contains(got.stdout, want) {
			t.Errorf("runner list does not mention %s", want)
		}
	}
	if !strings.Contains(got.stdout, "not built") {
		t.Error("runner list does not distinguish the runners that are not built")
	}

	doc := run(t, "runner", "doc", "manage.status")
	if doc.code != 0 || !strings.Contains(doc.stdout, "manage.status") {
		t.Errorf("runner doc = %+v", doc)
	}
	pending := run(t, "runner", "doc", "queue.insert")
	if pending.code != 0 || !strings.Contains(pending.stdout, "Not built yet") {
		t.Errorf("runner doc queue.insert = %+v", pending)
	}
	// And it says what it is waiting for, not just that it is waiting.
	if !strings.Contains(pending.stdout, "durable work queue") {
		t.Errorf("runner doc queue.insert says nothing useful: %+v", pending)
	}
	if bad := run(t, "runner", "nosuchrunner"); bad.code == 0 {
		t.Errorf("a runner name with no module was accepted: %+v", bad)
	}
}

// backticked returns the text inside the first pair of backticks, or
// the whole cell when there is no pair.
func backticked(cell string) string {
	_, rest, found := strings.Cut(cell, "`")
	if !found {
		return cell
	}
	inside, _, found := strings.Cut(rest, "`")
	if !found {
		return cell
	}
	return inside
}

// Salt writes a grain match as `-G 'os:FreeBSD' test.ping`, and the
// argument parser gives a single-letter flag the next token as its
// value — so the target arrives in the flag, not in the positionals.
//
// `run` read those flags with args.Bool, which returns the default for
// a value like "os:FreeBSD". Both the target and the kind were lost, and
// the operator was told the command needed a target they had just given.
func TestAMatcherFlagCarriesTheTarget(t *testing.T) {
	for _, c := range []struct {
		name       string
		argv       []string
		wantKind   string
		wantTarget string
		wantFun    string
	}{
		{"short grain", []string{"-G", "os:FreeBSD", "test.ping"}, "G", "os:FreeBSD", "test.ping"},
		{"long grain", []string{"--grain", "os:FreeBSD", "test.ping"}, "grain", "os:FreeBSD", "test.ping"},
		{"list", []string{"-L", "a.example,b.example", "test.ping"}, "L", "a.example,b.example", "test.ping"},
		{"plain glob", []string{"*", "test.ping"}, "", "*", "test.ping"},
		{"glob with a kind flag before it", []string{"-E", "web.*", "test.ping"}, "E", "web.*", "test.ping"},
		// A target that is also a word for true or false is still a
		// target. These were read as a bare switch and dropped, and the
		// command said it needed a target. DIVERGENCE 5.604.
		{"a list of one node named 1", []string{"-L", "1", "test.ping"}, "L", "1", "test.ping"},
		{"a node named no", []string{"-L", "no", "test.ping"}, "L", "no", "test.ping"},
		{"a node named on", []string{"--list", "on", "test.ping"}, "list", "on", "test.ping"},
		{"a glob named yes", []string{"-E", "yes", "test.ping"}, "E", "yes", "test.ping"},
		{"a nodegroup named off", []string{"-N", "off", "test.ping"}, "N", "off", "test.ping"},
		{"TRUE in capitals", []string{"-L", "TRUE", "test.ping"}, "L", "TRUE", "test.ping"},
		{"false with =", []string{"--list=false", "test.ping"}, "list", "false", "test.ping"},
		{"0", []string{"-L", "0", "test.ping"}, "L", "0", "test.ping"},
		// A bare flag, written last, is still a switch, and the target
		// is the first positional.
		{"a bare flag at the end", []string{"web1", "test.ping", "-L"}, "L", "web1", "test.ping"},
	} {
		t.Run(c.name, func(t *testing.T) {
			args, err := cli.Parse(c.argv)
			if err != nil {
				t.Fatal(err)
			}
			kind, target, fun, _, err := resolveTarget(args)
			if err != nil {
				t.Fatal(err)
			}
			if kind != c.wantKind {
				t.Errorf("kind = %q, want %q", kind, c.wantKind)
			}
			if target != c.wantTarget {
				t.Errorf("target = %q, want %q", target, c.wantTarget)
			}
			if fun != c.wantFun {
				t.Errorf("function = %q, want %q", fun, c.wantFun)
			}
		})
	}
}

// splitCommand splits a documented command line, honouring the single
// quotes the matrix uses around a target expression.
func splitCommand(s string) []string {
	var out []string
	var cur strings.Builder
	quoted := false
	for _, r := range s {
		switch {
		case r == '\'':
			quoted = !quoted
		case r == ' ' && !quoted:
			if cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteRune(r)
		}
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

// TestCommandMatrixTargetsParse closes the half of TestCommandMatrixIsTrue
// that `--help` cannot reach.
//
// That test asks `run` and `ssh` what they are rather than running them,
// which is right — one dispatches to a fleet and the other opens ssh
// connections — but it means the flags in a row are never read. The
// matrix promised `halostat-hub run -G 'os:FreeBSD' state.apply` worked
// while the target was being swallowed by the flag, and said so for
// months.
//
// Parsing is the part that can be checked without doing anything: a row
// has to yield a target and a function.
func TestCommandMatrixTargetsParse(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "docs", "command-reference.md"))
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, row := range strings.Split(string(data), "\n") {
		cells := matrixRow(row)
		if len(cells) < 3 || !strings.Contains(cells[2], "works") {
			continue
		}
		text := backticked(cells[1])
		// A row written with an ellipsis is an illustration of one flag
		// rather than a whole command, and has no target to find.
		if strings.Contains(text, "…") || strings.Contains(text, "...") {
			continue
		}
		command := splitCommand(text)
		if len(command) < 3 || command[0] != "halostat-hub" {
			continue
		}
		if command[1] != "run" && command[1] != "ssh" {
			continue
		}
		args, err := cli.Parse(command[2:])
		if err != nil {
			t.Errorf("%s does not parse: %v", backticked(cells[1]), err)
			continue
		}
		_, target, fun, _, err := resolveTarget(args)
		if err != nil {
			t.Errorf("the matrix says %q works, and it yields no target: %v",
				backticked(cells[1]), err)
			continue
		}
		checked++
		if target == "" || fun == "" {
			t.Errorf("%s yields target %q and function %q",
				backticked(cells[1]), target, fun)
		}
	}
	if checked == 0 {
		t.Error("no run or ssh rows were checked; this check has stopped checking")
	}
	t.Logf("checked %d documented target forms", checked)
}

// throwawayKeyring builds a GNUPGHOME with one usable key and returns it
// with a gpg helper bound to it.
//
// The keyring is deliberately *not* exported into this process's
// environment. Every defect this harness has caught was a command that
// read the keyring from the environment instead of from configuration,
// so a test that set GNUPGHOME here would pass against exactly the code
// it is meant to fail against.
func throwawayKeyring(t *testing.T) (string, func(...string) *exec.Cmd) {
	t.Helper()
	home := t.TempDir()
	if err := os.Chmod(home, 0o700); err != nil {
		t.Fatal(err)
	}
	gpg := func(args ...string) *exec.Cmd {
		c := exec.Command("gpg", args...)
		c.Env = append(os.Environ(), "GNUPGHOME="+home)
		return c
	}
	if out, err := gpg("--batch", "--pinentry-mode", "loopback", "--passphrase", "",
		"--quick-generate-key", "hub test <t@example.invalid>", "default", "default", "never").
		CombinedOutput(); err != nil {
		t.Skipf("a throwaway key could not be generated here: %v\n%s", err, out)
	}
	t.Cleanup(func() { _ = exec.Command("gpgconf", "--kill", "gpg-agent").Run() })
	return home, gpg
}

// armoredFor encrypts a value to the throwaway key, indented to sit
// under a YAML block scalar.
//
// `--cipher-algo AES256` is what lets this run on a host in FIPS mode;
// see TestLintDecryptsAndRedacts. DIVERGENCE 5.83.
func armoredFor(t *testing.T, gpg func(...string) *exec.Cmd, secret, indent string) string {
	t.Helper()
	enc := gpg("--batch", "--yes", "--trust-model", "always", "--cipher-algo", "AES256",
		"--encrypt", "--armor", "-r", "t@example.invalid")
	enc.Stdin = strings.NewReader(secret)
	armored, err := enc.Output()
	if err != nil {
		t.Fatalf("encrypting: %v", err)
	}
	return strings.ReplaceAll(strings.TrimRight(string(armored), "\n"), "\n", "\n"+indent)
}

// TestDoctorDecryptsWithTheConfiguredKeyring. `doctor` compiles pillar
// to find out whether it compiles, and compiling a `#!yaml|gpg` file
// decrypts it — so the check needs the hub's keyring and the hub's
// redactor, exactly as serving does.
//
// It had neither. `hubPillarCheck` built a `pillar.Config` by hand and
// left `GPG` unassigned, so the check invoked gpg with whatever
// GNUPGHOME the operator happened to have and reported
//
//	fail  pillar compilation  ... could not be decrypted: No secret key
//
// on a hub that was serving that same pillar, decrypted, to every node
// in the estate. The report was wrong, not the pillar. DIVERGENCE 5.110.
func TestDoctorDecryptsWithTheConfiguredKeyring(t *testing.T) {
	if _, err := exec.LookPath("gpg"); err != nil {
		t.Skip("no gpg on PATH; SPEC 12.6 drives the system binary")
	}
	const secret = "s3cret-value-from-the-pillar"
	home, gpg := throwawayKeyring(t)

	pillarDir := t.TempDir()
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(pillarDir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("top.sls", "base:\n  '*':\n    - secrets\n")
	write("secrets.sls", "#!yaml|gpg\ntoken: |\n    "+armoredFor(t, gpg, secret, "    ")+"\n")

	dir := t.TempDir()
	cfg := filepath.Join(dir, "hub.yaml")
	if err := os.WriteFile(cfg, []byte(
		"pillar_roots:\n  base:\n    - "+pillarDir+"\ngpg_home: "+home+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	got := run(t, "doctor", "--config", cfg, "--out", "nested")
	all := got.stdout + got.stderr

	// The pillar row has to pass. Asserting on the absence of the
	// failure alone would also hold if the check stopped running.
	if !strings.Contains(all, "pillar compilation") {
		t.Fatalf("doctor did not run the pillar check at all:\n%s", all)
	}
	if strings.Contains(all, "could not be decrypted") || strings.Contains(all, "No secret key") {
		t.Errorf("doctor read the environment's keyring instead of gpg_home:\n%s", all)
	}
	if !strings.Contains(all, "compiles, 1 top-level key(s)") {
		t.Errorf("the pillar should compile against the configured keyring:\n%s", all)
	}
	// Decrypting is not enough: the value must reach the redactor, or
	// doctor prints the pillar's secrets in its own report.
	if strings.Contains(all, secret) {
		t.Errorf("the decrypted value reached doctor's output:\n%s", all)
	}
}

// TestDoctorRunsWithItsOwnDefaults. `doctor` documents `--out summary` as
// its default and then could not accept it: it passed that default
// straight to cli.ParseFormat, which knows only renderings of a value
// tree, so bare `halostat-hub doctor` exited 1 with
//
//	halostat: unknown output format "summary"; halostat offers nested, json, ...
//
// A command that cannot run with the flags it prints in its own help is
// not a formatting bug; it is the whole command. Nothing caught it
// because every test that ran `doctor` passed `--out` explicitly.
// DIVERGENCE 5.158.
func TestDoctorRunsWithItsOwnDefaults(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "hub.yaml")
	if err := os.WriteFile(cfg, []byte("pillar_roots:\n  base: []\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// No --out at all: the path an operator actually types.
	bare := run(t, "doctor", "--config", cfg)
	all := bare.stdout + bare.stderr
	if strings.Contains(all, "unknown output format") {
		t.Fatalf("bare `doctor` rejected its own default:\n%s", all)
	}
	// It has to have produced the report, not merely avoided the error.
	for _, want := range []string{"halostat-hub doctor", "certificate validity and expiry"} {
		if !strings.Contains(all, want) {
			t.Errorf("bare `doctor` printed no %q:\n%s", want, all)
		}
	}

	// Naming the default explicitly is the same request.
	if got := run(t, "doctor", "--config", cfg, "--out", "summary"); got.stdout+got.stderr != all {
		t.Errorf("`--out summary` and no --out disagree:\n%s\n---\n%s", all, got.stdout+got.stderr)
	}

	// The structured formats still work, and are still structured.
	asJSON := run(t, "doctor", "--config", cfg, "--out", "json")
	if !strings.Contains(asJSON.stdout, "\"checks\"") {
		t.Errorf("`--out json` did not produce the report as JSON:\n%s", asJSON.stdout)
	}

	// And a genuinely wrong format is still refused -- the error was the
	// only thing working here before, and it must not have been lost.
	bad := run(t, "doctor", "--config", cfg, "--out", "xml")
	if !strings.Contains(bad.stdout+bad.stderr, "unknown output format") {
		t.Errorf("`--out xml` was accepted:\n%s", bad.stdout+bad.stderr)
	}
}

// `lint` shows the rendered lines around a YAML error, and `--rendered`
// the whole of each file's output; `--rendered` takes no value, so the
// path after it is still a path. DIVERGENCE 5.261.
func TestLintShowsWhatTheTemplateRendered(t *testing.T) {
	tree := salttree(t, map[string]string{
		"bad.sls":  "{% for u in ['alice', 'bob'] %}\nuser_{{ u }}:\n  user.present:\n    - name: {{ u }}\n  - shell: /bin/sh\n{% endfor %}\n",
		"good.sls": "{% set n = 2 %}\nx: {{ n }}\n",
	})
	got := run(t, "lint", "--root", tree, filepath.Join(tree, "bad.sls"))
	if got.code != 1 || !strings.Contains(got.stdout, "rendered output around line 5") ||
		!strings.Contains(got.stdout, "    - name: alice") {
		t.Errorf("a YAML error should show the rendered lines around it: %+v", got)
	}

	got = run(t, "lint", "--root", tree, "--rendered", filepath.Join(tree, "good.sls"))
	if got.code != 0 || !strings.Contains(got.stdout, "renders and parses") ||
		!strings.Contains(got.stdout, "| x: 2") {
		t.Errorf("--rendered should print the output of a clean file: %+v", got)
	}
}

// `-h` after a subcommand describes the program and runs nothing, as `--help`
// does: serve would bind a listener and keys would open key material
// (issue 882).
func TestAShortHelpFlagDescribesTheProgramAndRunsNothing(t *testing.T) {
	for _, subcommand := range []string{"serve", "keys", "doctor"} {
		got := run(t, subcommand, "-h")
		if got.code != 0 || !strings.Contains(got.stdout, "Usage:") {
			t.Errorf("%s -h: exit %d, stdout %q, stderr %q", subcommand, got.code, got.stdout, got.stderr)
		}
	}
}
