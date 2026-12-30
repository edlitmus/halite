package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/halostat/halostat/internal/fips"
)

// pin is what the Makefile says the FIPS build is: the module version
// GOFIPS140 is set to, and the snapshot and digest the security policy
// gives for it.
type pin struct{ module, snapshot, sha256 string }

func readPin(t *testing.T) pin {
	t.Helper()
	mk, err := os.ReadFile(filepath.Join("..", "..", "Makefile"))
	if err != nil {
		t.Fatal(err)
	}
	get := func(name string) string {
		m := regexp.MustCompile(`(?m)^` + name + `\s*\?=\s*(\S+)\s*$`).FindSubmatch(mk)
		if m == nil {
			t.Fatalf("the Makefile has no %s", name)
		}
		return string(m[1])
	}
	return pin{get("FIPS_MODULE"), get("FIPS_SNAPSHOT"), get("FIPS_SNAPSHOT_SHA256")}
}

// goroot is the toolchain these tests run under, which in CI and in the
// release is the pinned one.
func goroot(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("no go command on PATH, so there is no toolchain to check")
	}
	out, err := exec.Command("go", "env", "GOROOT").Output()
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(out))
}

// The module version, the snapshot and the digest are three facts about
// one thing, copied from one document, and they are moved together or
// not at all. internal/fips.CertifiedModule is what a FIPS test build
// holds itself to, and SPEC 27.4 is what an assessor reads, so all of
// them are held to the Makefile here.
func TestThePinAgreesWithItselfTheCodeAndSPEC(t *testing.T) {
	p := readPin(t)
	if p.module != fips.CertifiedModule {
		t.Errorf("the Makefile builds module %s and internal/fips.CertifiedModule is %s", p.module, fips.CertifiedModule)
	}
	if p.snapshot != p.module && !strings.HasPrefix(p.snapshot, p.module+"-") {
		t.Errorf("FIPS_SNAPSHOT %s is not a snapshot of FIPS_MODULE %s", p.snapshot, p.module)
	}
	if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(p.sha256) {
		t.Errorf("FIPS_SNAPSHOT_SHA256 %q is not a lower-case SHA-256", p.sha256)
	}
	spec, err := os.ReadFile(filepath.Join("..", "..", "SPEC.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"`GOFIPS140=" + p.module + "`",
		"`lib/fips140/" + p.snapshot + ".zip`",
		"`" + p.sha256 + "`",
		"`build GOFIPS140=" + p.snapshot + "`",
	} {
		if !strings.Contains(string(spec), want) {
			t.Errorf("SPEC.md does not say %s, which the build uses", want)
		}
	}
}

// The test that fails when the toolchain pin and the FIPS pin disagree:
// a toolchain that does not carry the certified snapshot, or carries a
// different file under its name, cannot build the certified module.
func TestThisToolchainCarriesTheCertifiedSnapshot(t *testing.T) {
	p := readPin(t)
	if err := checkSource(goroot(t), p.snapshot, p.sha256); err != nil {
		t.Error(err)
	}
}

// Built for real, because what is being checked is what the toolchain
// writes into a binary, and a fixture of that would be a guess about it.
func TestTheCheckTakesTheSnapshotAndNothingElse(t *testing.T) {
	if testing.Short() {
		t.Skip("builds two binaries")
	}
	p := readPin(t)
	goroot(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module probe\n\ngo 1.26\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\n\nfunc main() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	build := func(name string, env ...string) string {
		t.Helper()
		out := filepath.Join(dir, name)
		cmd := exec.Command("go", "build", "-o", out, ".")
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOFLAGS=", "GOPROXY=off", "GOTOOLCHAIN=local", "GOFIPS140=")
		cmd.Env = append(cmd.Env, env...)
		if b, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("go build %s: %v\n%s", name, err, b)
		}
		return out
	}
	certified := build("certified", "GOFIPS140="+p.module)
	plain := build("plain")

	if err := checkBinary(certified, p.snapshot); err != nil {
		t.Errorf("a GOFIPS140=%s build is refused: %v", p.module, err)
	}
	if err := checkBinary(plain, p.snapshot); err == nil || !strings.Contains(err.Error(), "without GOFIPS140") {
		t.Errorf("a build without GOFIPS140 is not refused as one: %v", err)
	}
	// The version alone is what the old check accepted, and a prefix of
	// the snapshot is not the snapshot.
	if p.snapshot != p.module {
		if err := checkBinary(certified, p.module); err == nil {
			t.Errorf("a %s build passes as the bare version %s", p.snapshot, p.module)
		}
	}
	if err := checkBinary(certified, p.snapshot+"0"); err == nil {
		t.Error("a binary passes as a snapshot it was not built from")
	}
}

func TestTheSourceCheckRefusesAMissingOrDifferentZip(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "lib", "fips140"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "lib", "fips140", "v9.9.9-x.zip"), []byte("module source\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// sha256 of "module source\n", from `shasum -a 256`.
	const sum = "d6e34409d8e34f70973d38adfaed15e50550c16ee9356d3a518a07608d6855ab"
	if err := checkSource(root, "v9.9.9-x", sum); err != nil {
		t.Errorf("the right zip is refused: %v", err)
	}
	if err := checkSource(root, "v9.9.9-x", strings.ToUpper(sum)); err != nil {
		t.Errorf("an upper-case digest is refused: %v", err)
	}
	got := func() string {
		err := checkSource(root, "v9.9.9-x", strings.Repeat("0", 64))
		if err == nil {
			t.Fatal("a zip with another digest was accepted")
		}
		return err.Error()
	}()
	if !strings.Contains(got, "not the certified module source") {
		t.Errorf("a digest mismatch reads as %q", got)
	}
	if err := checkSource(root, "v9.9.9-y", sum); err == nil || !strings.Contains(err.Error(), "does not carry") {
		t.Errorf("a missing snapshot reads as %v", err)
	}
}
