package main

import (
	"fmt"

	"github.com/halostat/halostat/internal/cli"
	"github.com/halostat/halostat/internal/config"
	"github.com/halostat/halostat/internal/extension"
	"github.com/halostat/halostat/internal/extpillar"
	"github.com/halostat/halostat/internal/pillar"
)

// extPillarSources builds the external pillar sources of SPEC 12.7 from
// `ext_pillar`.
//
// The list keeps Salt's shape — single-key mappings, the key naming the
// source — because that is what an existing configuration holds and
// there is no value in churning it. What changed is underneath: a source
// is a signed, pinned extension of kind `pillar` rather than a Python
// file the host imports, so a name with no extension behind it is
// refused at startup instead of being loaded from whatever happens to
// be on the file server.
//
// Fatal rather than a warning, throughout. A hub that starts without a
// source its configuration names goes on to serve every node a pillar
// missing whatever that source held, which is the partial pillar SPEC
// 12.7 spends a paragraph refusing.
func extPillarSources(h *hubContext, runtime *extension.Runtime) []pillar.ExtSource {
	raw, ok := h.cfg.Get("ext_pillar")
	if !ok || raw == nil {
		return nil
	}
	specs, err := extpillar.ParseList(raw, h.cfg.String("ext_pillar_fail", "hard") == "ignore")
	if err != nil {
		cli.Fatalf("%v", err)
	}
	if len(specs) == 0 {
		return nil
	}

	// Every string a secret source returns is a secret as far as this
	// hub can tell -- `aws_secrets_manager` exists to fetch them -- and
	// nothing was recording them. DIVERGENCE 5.110. A source configured
	// `secret: false` is not recorded (5.257).
	sources, err := extpillar.Sources(specs, runtime, h.secrets.Add)
	if err != nil {
		cli.Fatalf("%v", err)
	}

	// Started here so that a bundle whose executable will not run is a
	// hub that does not start, rather than a hub that fails the first
	// node's pillar. The handshake is also what proves the extension
	// provides `ext_pillar` at all.
	for _, spec := range specs {
		loaded, _ := runtime.Get(spec.Name)
		if err := h.warmExtension(loaded); err != nil {
			cli.Fatalf("the external pillar source %q did not start: %v", spec.Name, err)
		}
		if !provides(loaded, extpillar.EntryPoint) {
			cli.Fatalf("the %q extension is kind `pillar` and does not provide %s(); "+
				"an external pillar source is asked for that function and nothing else",
				spec.Name, extpillar.EntryPoint)
		}
		h.log.Info("external pillar source ready",
			"source", spec.Name,
			"version", loaded.Bundle.Manifest.Version,
			"fail", failWord(spec.Ignore),
			"secret", !spec.Plain,
			"section", "12.7")
	}
	return sources
}

// extPillarWithoutRoots reports a configuration that names external
// pillar sources and no `pillar_roots`.
//
// The hub compiles pillar only when it has roots; without them it tells a
// node that asks that it compiles none, and the node compiles its own. The
// sources are run as part of that compile and nowhere else, so on a hub
// with no roots `ext_pillar` was never read at all -- not parsed, not
// loaded, not refused. A source the configuration named, misspelt or
// misconfigured, started without complaint, and every node went without
// what it held. Found by a startup test of `secret: false` that ran until
// it was killed. DIVERGENCE 5.258.
//
// Refused rather than made to work. Compiling a pillar of external
// sources alone would make this hub start answering pillar requests it
// declines today, and every node of it stop compiling its own -- a change
// to the whole estate's pillar, made by a setting that reads as adding a
// source. A tree that wants only external pillar gives the hub a pillar
// root with a top file that lists nothing.
func extPillarWithoutRoots(cfg *config.Config) error {
	if len(cfg.Roots("pillar_roots")) > 0 {
		return nil
	}
	raw, ok := cfg.Get("ext_pillar")
	if !ok || raw == nil {
		return nil
	}
	if list, ok := raw.([]any); ok && len(list) == 0 {
		return nil
	}
	return fmt.Errorf("`ext_pillar` names external pillar sources and `pillar_roots` is not set. " +
		"This hub compiles pillar only from its pillar roots, so without them it compiles none, " +
		"never runs those sources, and its nodes compile their own pillar without them. " +
		"Set `pillar_roots` -- a root holding a top.sls that lists nothing is enough for a " +
		"pillar of external sources alone -- or remove `ext_pillar`")
}

// provides reports whether a loaded extension declared a function at
// handshake.
func provides(loaded *extension.Loaded, name string) bool {
	for _, sig := range loaded.Functions {
		if sig.Function == name {
			return true
		}
	}
	return false
}

func failWord(ignore bool) string {
	if ignore {
		return "ignore"
	}
	return "hard"
}
