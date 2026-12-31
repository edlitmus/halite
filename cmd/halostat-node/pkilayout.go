package main

import (
	"github.com/halostat/halostat/internal/cli"
	"github.com/halostat/halostat/internal/pki"
)

// pkiFiles is the one way this binary turns `pki_dir` (or `--pki-dir`, which
// is the same root) into the node's key directory, `<root>/node`. It moves an
// old flat layout into place on the way and says what it moved through the
// node's log (DIVERGENCE 5.836). Repeating it costs a directory listing, so
// every command that needs the files asks rather than trusting that another
// did.
func (n *node) pkiFiles(args *cli.Args) pki.Files {
	root := args.Flag("pki-dir", n.cfg.PathUnderRoot("pki_dir", "pki"))
	files, err := pki.OpenRole(root, pki.RoleNode, func(msg string) {
		n.log.Info(msg, "component", "pki")
	})
	if err != nil {
		cli.Fatalf("%v", err)
	}
	return files
}
