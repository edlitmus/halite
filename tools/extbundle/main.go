// Command extbundle signs an extension bundle.
//
// For the lab and for whoever publishes an extension: it digests a
// directory, writes the manifest, and signs the Merkle root. It is a
// thin front on extension.SignBundle, which `halostat-hub extensions sign`
// uses too; unlike that command it generates the key the first time.
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/halostat/halostat/internal/extension"
	"github.com/halostat/halostat/internal/jobsign"
)

func main() {
	dir := flag.String("dir", "", "the bundle directory")
	name := flag.String("name", "", "the extension name")
	version := flag.String("version", "1.0.0", "the version")
	kind := flag.String("kind", "module", "the extension kind")
	exe := flag.String("exe", "", "the executable, relative to the directory")
	declares := flag.String("declares", "", "what it needs, comma separated")
	keyFile := flag.String("key", "", "the signing key; generated when absent")
	platform := flag.String("platform", "",
		"goos/goarch the executable is for; read from the executable when absent, and refused when it disagrees")
	flag.Parse()

	if *dir == "" || *name == "" || *exe == "" {
		fmt.Fprintln(os.Stderr, "usage: extbundle -dir <dir> -name <name> -exe <file>")
		os.Exit(2)
	}

	// Before the key: a bundle that is going to be refused should not
	// leave a freshly generated signing key behind it.
	_, err := extension.ExecutablePlatform(filepath.Join(*dir, *exe), *platform)
	check(err)

	private := loadOrCreateKey(*keyFile)

	root, err := extension.SignBundle(extension.SignOptions{
		Dir: *dir, Name: *name, Version: *version, Kind: *kind, Exe: *exe,
		Platform: *platform, Declares: extension.SplitDeclares(*declares), Key: private,
	})
	check(err)

	lines, err := extension.FormatTrustKeys("lab", private)
	check(err)
	for _, line := range lines {
		fmt.Println("trust_key:", line)
	}
	fmt.Printf("root: %x\n", root)
}

func loadOrCreateKey(path string) *jobsign.PrivateKey {
	if path != "" {
		if private, err := extension.LoadSigningKey(path); err == nil {
			return private
		} else if !os.IsNotExist(err) {
			check(err)
		}
	}
	if path == "" {
		// A key nobody keeps: the bundle it signs verifies only for
		// whoever copies the trust_key line this prints.
		dir, err := os.MkdirTemp("", "extbundle-key-")
		check(err)
		defer os.RemoveAll(dir)
		path = filepath.Join(dir, "key")
	}
	_, err := extension.CreateSigningKey(path, "")
	check(err)
	private, err := extension.LoadSigningKey(path)
	check(err)
	return private
}

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "extbundle:", err)
		os.Exit(1)
	}
}
