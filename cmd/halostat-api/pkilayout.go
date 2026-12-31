package main

import (
	"fmt"
	"os"

	"github.com/halostat/halostat/internal/cli"
	"github.com/halostat/halostat/internal/config"
	"github.com/halostat/halostat/internal/pki"
)

// apiFiles is the directory this service reads its operator certificate and
// the CA from: the hub's, `<pki_dir>/hub`, because that is where
// `halostat-hub keys operator create` writes them (DIVERGENCE 5.836). It moves
// an old flat layout into place on the way, as the hub does, and a service
// that cannot write the directory says so rather than reading nothing.
func apiFiles(args *cli.Args, cfg *config.Config) (pki.Files, error) {
	root := args.Flag("pki-dir", cfg.PathUnderRoot("pki_dir", "pki"))
	return pki.OpenRole(root, pki.RoleHub, func(msg string) { fmt.Fprintln(os.Stderr, msg) })
}
