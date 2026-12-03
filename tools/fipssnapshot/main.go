// Command fipssnapshot refuses a `-fips` artifact that was not built from
// the certified snapshot of the Go Cryptographic Module (SPEC 27.4).
//
//	fipssnapshot -goroot DIR -snapshot NAME -sha256 HEX FILE...
//
// It does the two things a module's security policy tells whoever builds
// with it to do, and nothing else:
//
//  1. Check that the toolchain's lib/fips140/NAME.zip, the module source
//     the build compiled, has the SHA-256 the security policy gives.
//  2. Check that every binary records `build GOFIPS140=NAME` -- the line
//     the policy says `go version -m` must print for the module to have
//     been "configured correctly". Exactly that line: a prefix is not
//     enough, and neither is the module's version.
//
// # Why the version is not enough
//
// `make fips-verify` asked each binary for its module version and looked
// for `fips v1.0.0` and `self-tests passed`. A module version names a
// release of the module, and one version can have more than one snapshot.
// go1.27.4 carries `lib/fips140/v1.26.0.zip`; the v1.26.0 security policy
// (CMVP #5581) names `v1.26.0-cd900eea.zip`, with a different SHA-256, and
// Go re-sealed v1.26.0 on its release branches after go1.27.4 was cut. A
// go1.27.4 build with GOFIPS140=v1.26.0 reports "fips mode on, module
// v1.26.0, self-tests passed", which is everything fips-verify looked for,
// and it is not the certified module. Moving the pin on that toolchain
// would have passed the gate.
//
// # Why this reads the binary rather than running it
//
// debug/buildinfo reads the build settings out of a binary for any OS and
// architecture without executing it, so the cross-compiled release set
// (`make fips-cross`, which `make dist` publishes) is checked as well as
// the native one. fips-verify has to run what it checks, so it could never
// look at the binaries that are actually released, and nothing did.
//
// # Why the toolchain's zip is hashed here
//
// The name in the binary says which file the toolchain compiled; it does
// not say that file is the one that was assessed. The policy's own first
// instruction is to hash it. A toolchain that carries a different file
// under the certified name would pass check 2 and fail this one.
package main

import (
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

func main() {
	goroot := flag.String("goroot", "", "GOROOT of the toolchain that built the binaries (`go env GOROOT`)")
	snapshot := flag.String("snapshot", "", "the certified snapshot, as the security policy names it, e.g. v1.0.0-c2097c7c")
	sum := flag.String("sha256", "", "the SHA-256 of lib/fips140/SNAPSHOT.zip, as the security policy gives it")
	flag.Parse()
	if *goroot == "" || *snapshot == "" || *sum == "" || flag.NArg() == 0 {
		fmt.Fprintln(os.Stderr, "usage: fipssnapshot -goroot DIR -snapshot NAME -sha256 HEX FILE...")
		os.Exit(2)
	}
	failed := false
	if err := checkSource(*goroot, *snapshot, *sum); err != nil {
		fmt.Fprintln(os.Stderr, err)
		failed = true
	}
	for _, f := range flag.Args() {
		if err := checkBinary(f, *snapshot); err != nil {
			fmt.Fprintln(os.Stderr, err)
			failed = true
		}
	}
	if failed {
		os.Exit(1)
	}
	fmt.Printf("%d -fips artifacts were built from the certified snapshot %s (lib/fips140/%s.zip, sha256 %s)\n",
		flag.NArg(), *snapshot, *snapshot, *sum)
}

// checkSource holds the toolchain's copy of the module source to the
// digest the security policy gives for it.
func checkSource(goroot, snapshot, want string) error {
	p := filepath.Join(goroot, "lib", "fips140", snapshot+".zip")
	f, err := os.Open(p)
	if errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("this toolchain does not carry the certified snapshot %s: %s does not exist, "+
			"so no build with it can be the certified module; it needs a Go release that ships that file", snapshot, p)
	}
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return fmt.Errorf("%s: %w", p, err)
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != strings.ToLower(want) {
		return fmt.Errorf("%s has sha256 %s; the security policy for %s gives %s, so this is not the certified module source",
			p, got, snapshot, strings.ToLower(want))
	}
	return nil
}

// checkBinary holds one binary to the snapshot it must have been built
// from.
func checkBinary(path, snapshot string) error {
	got, ok, err := builtWith(path)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if !ok {
		return fmt.Errorf("%s was built without GOFIPS140, so its cryptography is the toolchain's and not the certified module", path)
	}
	if got != snapshot {
		return fmt.Errorf("%s was built with GOFIPS140=%s, not the certified snapshot %s", path, got, snapshot)
	}
	return nil
}

// builtWith returns the GOFIPS140 build setting a binary records, and
// whether it records one. A build without GOFIPS140, or with
// GOFIPS140=off, records none.
func builtWith(path string) (string, bool, error) {
	bi, err := buildinfo.ReadFile(path)
	if err != nil {
		return "", false, err
	}
	for _, s := range bi.Settings {
		if s.Key == "GOFIPS140" {
			return s.Value, true, nil
		}
	}
	return "", false, nil
}
