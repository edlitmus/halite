package main

import (
	"fmt"
	"os"

	"github.com/edlitmus/halite/internal/cli"
	"github.com/edlitmus/halite/internal/config"
	"github.com/edlitmus/halite/internal/pki"
)

// apiFiles is the directory this service reads its operator certificate and
// the CA from: the hub's, `<pki_dir>/hub`, because that is where
// `halite-hub keys operator create` writes them (DIVERGENCE 5.836). It moves
// an old flat layout into place on the way, as the hub does, and a service
// that cannot write the directory says so rather than reading nothing.
func apiFiles(args *cli.Args, cfg *config.Config) (pki.Files, error) {
	root := args.Flag("pki-dir", cfg.PathUnderRoot("pki_dir", "pki"))
	return pki.OpenRole(root, pki.RoleHub, func(msg string) { fmt.Fprintln(os.Stderr, msg) })
}
