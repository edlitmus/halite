package main

import (
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/halostat/halostat/internal/cli"
)

// See cmd/halostat-node/cli_test.go for the re-execution pattern.
const reexec = "HALOSTAT_TEST_REEXEC"

func TestMain(m *testing.M) {
	if os.Getenv(reexec) != "" {
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func run(t *testing.T, args ...string) (string, string, int) {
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
	return out.String(), errb.String(), code
}

// runWithStdin is the same with something on standard input, which is
// how the password reaches `account hash`: never as an argument, which
// reaches the process table and the shell history.
func runWithStdin(t *testing.T, stdin string, args ...string) (string, string, int) {
	t.Helper()
	cmd := exec.Command(os.Args[0], args...)
	cmd.Env = append(os.Environ(), reexec+"=1")
	cmd.Stdin = strings.NewReader(stdin)
	var out, errb strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatalf("%v: %v", args, err)
	}
	return out.String(), errb.String(), code
}

func TestVersion(t *testing.T) {
	out, _, code := run(t, "version")
	if code != 0 || !strings.HasPrefix(out, "halostat-api ") {
		t.Errorf("version = %q %d", out, code)
	}
}

// The subcommands this binary has must describe themselves rather than
// fail as typos. `serve` and `token` need state this test has none of,
// so they are asked what they are; `policy` is the hub's and says so.
func TestTheSubcommandsDescribeThemselves(t *testing.T) {
	out, _, code := run(t, "serve", "--help")
	if code != 0 || !strings.Contains(out, "halostat-api serve") {
		t.Errorf("serve --help = %q %d", out, code)
	}

	// Bare, each needs an argument and says which.
	_, errOut, code := run(t, "token")
	if code == 0 || !strings.Contains(errOut, "subcommand") {
		t.Errorf("token = %q %d", errOut, code)
	}
	_, errOut, code = run(t, "account")
	if code == 0 || !strings.Contains(errOut, "hash") {
		t.Errorf("account = %q %d", errOut, code)
	}

	// The policy is one file, read by the hub and by this service, and
	// there is one command for it.
	_, errOut, code = run(t, "policy")
	if code == 0 || !strings.Contains(errOut, "halostat-hub policy") {
		t.Errorf("policy = %q %d", errOut, code)
	}
}

// The password never becomes an argument, and the hash it produces
// carries its own parameters so the cost can be raised later.
func TestAccountHashReadsThePasswordFromStdin(t *testing.T) {
	out, _, code := runWithStdin(t, "hunter2\n", "account", "hash")
	if code != 0 {
		t.Fatalf("account hash exited %d: %q", code, out)
	}
	hash := strings.TrimSpace(out)
	if !strings.HasPrefix(hash, "pbkdf2-sha512$") {
		t.Fatalf("the hash is %q", hash)
	}
	if strings.Contains(hash, "hunter2") {
		t.Error("the password is in the hash output")
	}
	// Four fields: the algorithm, the cost, the salt, and the key.
	if n := strings.Count(hash, "$"); n != 3 {
		t.Errorf("the hash has %d separators: %q", n, hash)
	}
}

// TestUnknownSubcommandIsUsageNotSuccess is cmd/halostat-node's test of
// the same name. This one used to want 2 for a typo, which is the
// convention and also what a state run means by "converged" (DIVERGENCE
// 5.198). `account` and `token` exited 1 through cli.Fatalf, with a
// `return 2` after it that never ran; `token <typo>` also opened the
// token store first, so on a host without a state directory it reported
// the directory rather than the typo. All of them are cli.ExitUsage now,
// and `token <typo>` is judged before anything is opened, which is why
// it can be a row here with no configuration at all.
func TestUnknownSubcommandIsUsageNotSuccess(t *testing.T) {
	for _, argv := range [][]string{
		{},
		{"nosuchthing"},
		{"account"},
		{"account", "nosuchthing"},
		{"token"},
		{"token", "nosuchthing"},
	} {
		out, errOut, code := run(t, argv...)
		if code != cli.ExitUsage {
			t.Errorf("%q: exit = %d, want %d (stderr %q)", argv, code, cli.ExitUsage, errOut)
		}
		if errOut == "" || out != "" {
			t.Errorf("%q: stdout %q stderr %q", argv, out, errOut)
		}
	}
	if _, errOut, _ := run(t, "nosuchthing"); !strings.Contains(errOut, "unknown subcommand") {
		t.Errorf("a typo does not say so: %q", errOut)
	}
	if out, _, code := run(t, "help"); code != 0 || !strings.Contains(out, "Usage:") {
		t.Errorf("help = %q %d", out, code)
	}
}

// A flag the subcommand does not take is a usage error, 64, in this
// program as in the other two: cli.RejectUnknownFlags is shared, and
// exited 1. DIVERGENCE 5.219.
func TestAnUnknownFlagIsAUsageError(t *testing.T) {
	_, errb, code := run(t, "token", "list", "--root", t.TempDir(), "--no-such-flag")
	if code != cli.ExitUsage {
		t.Errorf("exit = %d, want %d: %s", code, cli.ExitUsage, errb)
	}
	if !strings.Contains(errb, "--no-such-flag is not a flag") {
		t.Errorf("the refusal does not name the flag: %s", errb)
	}
}

// A subcommand missing an operand, or given a number that is not one, is
// a usage error, 64. DIVERGENCE 5.221.
func TestMissingOperandsAndMalformedNumbersAreUsageErrors(t *testing.T) {
	for _, tc := range []struct {
		args []string
		says string
	}{
		{[]string{"token", "show"}, "token show needs a token identifier"},
		{[]string{"token", "revoke"}, "token revoke needs an identifier"},
		// The method is part of the principal; `alice` is held by no
		// token, and reported revoking none (DIVERGENCE 5.908).
		{[]string{"token", "revoke", "--principal", "alice"}, "such as local:alice"},
		{[]string{"token", "list", "--limit", "many"}, "--limit"},
		{[]string{"token", "list", "--limit=-1"}, "--limit"},
	} {
		name := strings.Join(tc.args, " ")
		_, errb, code := run(t, append(tc.args, "--root", t.TempDir())...)
		if code != cli.ExitUsage {
			t.Errorf("%s: exit = %d, want %d: %s", name, code, cli.ExitUsage, errb)
		}
		if !strings.Contains(errb, tc.says) {
			t.Errorf("%s: the message does not say %q: %s", name, tc.says, errb)
		}
	}
}

// `-h` after a subcommand describes the program and starts nothing, as
// `--help` does (issue 882).
func TestAShortHelpFlagDescribesTheProgramAndStartsNothing(t *testing.T) {
	for _, subcommand := range []string{"serve", "version"} {
		out, errOut, code := run(t, subcommand, "-h")
		if code != 0 || !strings.Contains(out, "Usage:") {
			t.Errorf("%s -h: exit %d, stdout %q, stderr %q", subcommand, code, out, errOut)
		}
	}
}
