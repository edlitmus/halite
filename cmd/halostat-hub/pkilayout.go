package main

import (
	"github.com/halostat/halostat/internal/cli"
	"github.com/halostat/halostat/internal/config"
	hlog "github.com/halostat/halostat/internal/log"
	"github.com/halostat/halostat/internal/pki"
)

// hubPKIRoot is `pki_dir`, or `--pki-dir`: the root, not the hub's directory.
// The hub's key material is in the `hub` directory under it (pki.OpenRole).
func hubPKIRoot(args *cli.Args, cfg *config.Config) string {
	return args.Flag("pki-dir", cfg.PathUnderRoot("pki_dir", "pki"))
}

// openHubFiles is the one way this binary turns the configured root into the
// hub's key directory, so serve, run, doctor, keys and extensions cannot
// disagree about where it is. It moves an old flat layout into place on the
// way (DIVERGENCE 5.836), saying what moved through logger when there is one,
// and stops on a layout it cannot move safely.
func openHubFiles(args *cli.Args, cfg *config.Config, logger *hlog.Logger) pki.Files {
	report := func(msg string) {
		if logger != nil {
			logger.Info(msg, "component", "pki")
		}
	}
	files, err := pki.OpenRole(hubPKIRoot(args, cfg), pki.RoleHub, report)
	if err != nil {
		cli.Fatalf("%v", err)
	}
	return files
}
