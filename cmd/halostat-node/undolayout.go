package main

import (
	"os"

	"github.com/halostat/halostat/internal/cli"
	"github.com/halostat/halostat/internal/config"
	"github.com/halostat/halostat/internal/pki"
)

// runUndoPKILayout is `halostat-node undo-pki-layout`. It reads pki_dir the way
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
