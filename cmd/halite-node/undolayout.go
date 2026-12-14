package main

import (
	"os"

	"github.com/edlitmus/halite/internal/cli"
	"github.com/edlitmus/halite/internal/config"
	"github.com/edlitmus/halite/internal/pki"
)

// runUndoPKILayout is `halite-node undo-pki-layout`. It reads pki_dir the way
// pkiFiles does and does not call it, which would migrate the layout this
// command exists to undo.
func runUndoPKILayout(args *cli.Args) int {
	cfg, err := config.Load(config.Node, config.LoadOptions{
		Path: args.Flag("config", ""), Root: args.Flag("root", config.DefaultRoot), AllowMissing: true,
	})
	if err != nil {
		cli.Fatalf("%v", err)
	}
	root := args.Flag("pki-dir", cfg.PathUnderRoot("pki_dir", "pki"))
	return pki.UndoCommand(os.Stdout, os.Stderr, root, args.Bool("dry-run", false))
}
