package main

import (
	"os"

	"github.com/halostat/halostat/internal/cli"
	"github.com/halostat/halostat/internal/config"
	"github.com/halostat/halostat/internal/pki"
)

// runUndoPKILayout is `halostat-hub undo-pki-layout`. It reads pki_dir the way
// serve does and does not go through openHubFiles, which would migrate the
// layout this command exists to undo.
func runUndoPKILayout(args *cli.Args) int {
	cfg, err := config.Load(config.Hub, config.LoadOptions{
		Path: args.Flag("config", ""), Root: args.Flag("root", config.DefaultRoot), AllowMissing: true,
	})
	if err != nil {
		cli.Fatalf("%v", err)
	}
	return pki.UndoCommand(os.Stdout, os.Stderr, hubPKIRoot(args, cfg), args.Bool("dry-run", false))
}
