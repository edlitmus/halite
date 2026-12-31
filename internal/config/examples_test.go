package config

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The example configurations in contrib/examples are documentation that
// executes, which is the only kind that stays true. Each is loaded as the
// program it is written for, and a warning is a failure: halostat reports
// an unrecognised key rather than ignoring it, so an example carrying one
// teaches a setting that does not exist.
func TestExampleConfigurationsLoadCleanly(t *testing.T) {
	dir := filepath.Join("..", "..", "contrib", "examples")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}

	found := 0
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".yaml") {
			continue
		}
		if notAConfiguration(e.Name()) {
			continue
		}
		found++
		t.Run(e.Name(), func(t *testing.T) {
			role, ok := roleForExample(e.Name())
			if !ok {
				t.Fatalf("%s does not say which program it is for; "+
					"name it node-*.yaml, hub*.yaml, or api*.yaml", e.Name())
			}
			cfg, err := Load(role, LoadOptions{Path: filepath.Join(dir, e.Name())})
			if err != nil {
				t.Fatalf("%v", err)
			}
			for _, w := range cfg.Warnings {
				t.Errorf("%v", w)
			}
		})
	}
	if found == 0 {
		t.Error("there are no example configurations; this check has stopped checking anything")
	}
}

// notAConfiguration reports whether an example is one of the files with
// its own grammar and its own parser rather than a program's
// configuration: the RBAC policy, and the local account file.
//
// Each is loaded by the command that owns it, with the claims its
// comments make asserted — see cmd/halostat-hub and cmd/halostat-api. They
// are excluded here rather than skipped silently so that adding a third
// such file has to be a decision.
func notAConfiguration(name string) bool {
	switch name {
	case "policy.yaml", "accounts.yaml":
		return true
	}
	return false
}

func roleForExample(name string) (Role, bool) {
	switch {
	case strings.HasPrefix(name, "node"):
		return Node, true
	case strings.HasPrefix(name, "hub"):
		return Hub, true
	case strings.HasPrefix(name, "api"):
		return API, true
	}
	return 0, false
}

// Most of what an example teaches is commented out — the settings an
// operator uncomments when they need them. Those never reach Load, so
// the check above never sees them, and a typo in one ships as
// documentation of a setting that does not exist.
//
// Every commented key is therefore held to the same standard as a live
// one: it has to be a real key, and it has to belong to the program the
// file is for. `pillar_roots` was marked hub-only while every masterless
// node read it, which the generated reference then taught.
func TestCommentedExampleKeysAreRealKeysForTheirProgram(t *testing.T) {
	dir := filepath.Join("..", "..", "contrib", "examples")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}

	// A top-level key, live or commented: nothing before it but an
	// optional comment marker, then one lowercase identifier and a
	// colon. Indented lines are values, and prose does not look like
	// this.
	key := regexp.MustCompile(`^(?:#\s?)?([a-z][a-z0-9_]*):(?:\s|$)`)

	checked := 0
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".yaml") {
			continue
		}
		if notAConfiguration(e.Name()) {
			continue
		}
		role, ok := roleForExample(e.Name())
		if !ok {
			continue
		}
		allowed := map[string]bool{}
		for _, k := range KeysFor(role) {
			allowed[k.Name] = true
		}
		known := map[string]bool{}
		for _, r := range []Role{Node, Hub, API} {
			for _, k := range KeysFor(r) {
				known[k.Name] = true
			}
		}

		src, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(src), "\n") {
			m := key.FindStringSubmatch(line)
			if m == nil {
				continue
			}
			checked++
			switch {
			case !known[m[1]]:
				t.Errorf("%s:%d teaches %q, which is not a configuration key",
					e.Name(), i+1, m[1])
			case !allowed[m[1]]:
				// A key from another program, which an operator would
				// uncomment and find silently ignored. An example that
				// deliberately shows one — the hub setting a relay's
				// upstream needs — belongs in that program's file.
				t.Errorf("%s:%d teaches %q, which %s does not read",
					e.Name(), i+1, m[1], e.Name())
			}
		}
	}
	if checked == 0 {
		t.Error("no example keys were read; this check has stopped checking anything")
	}
	t.Logf("checked %d example keys", checked)
}

// No example sets a path that is right on one platform and wrong on the
// other.
//
// The same contrib/examples goes into every release archive, Linux and
// FreeBSD alike, and chapter 30 of the handbook says to start a hub from
// examples/hub.yaml. That file set pki_dir, state_dir and policy to the
// FreeBSD paths. Copied onto Ubuntu as the chapter says, the hub was
// refused by its own unit at first start: `creating
// /usr/local/etc/halostat/pki: mkdir /usr/local/etc/halostat: read-only file
// system`, status 78 (DIVERGENCE 5.624). Every one of those settings has a
// default that is right for the platform it runs on, so an example that
// leaves them commented is right everywhere.
//
// A directory that is the same on every platform (the cache and log
// directories) is not refused: it is right wherever the archive lands.
func TestExamplesNameNoPlatformSpecificPath(t *testing.T) {
	var differ []string
	for _, p := range PathTable() {
		if p.Linux != p.BSD {
			differ = append(differ, p.Linux, p.BSD)
		}
	}
	dir := filepath.Join("..", "..", "contrib", "examples")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".yaml") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		checked++
		for i, line := range strings.Split(string(b), "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			for _, d := range differ {
				if strings.Contains(line, d+"/") || strings.HasSuffix(strings.TrimRight(line, " '\""), d) {
					t.Errorf("%s:%d sets %q, which is a path on one platform only; "+
						"leave it commented so the platform's default applies:\n\t%s",
						e.Name(), i+1, d, line)
					break
				}
			}
		}
	}
	if checked == 0 {
		t.Error("there are no examples; this check has stopped checking anything")
	}
}

// An example that says "X by default" is making a claim about the key table,
// and the example's own line is the one an operator copies. examples/hub.yaml
// said "ecdsa-p256 by default" and set `key_algorithm: ecdsa-p256` for a
// year after the default became P-384 (DIVERGENCE 5.724), which kept every
// new hub on P-256 and told its operator that was the default (issue 883).
// Nothing compared the example with the table, because the example loaded
// cleanly either way.
func TestTheHubExampleNamesTheKeyAlgorithmDefault(t *testing.T) {
	var want string
	for _, k := range KeysFor(Hub) {
		if k.Name == "key_algorithm" {
			want = k.Default
		}
	}
	if want == "" {
		t.Fatal("the key table has no default for key_algorithm; this check has stopped checking anything")
	}

	src, err := os.ReadFile(filepath.Join("..", "..", "contrib", "examples", "hub.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)

	claimed := regexp.MustCompile(`(?m)^#\s*(ecdsa-p\d+) by default`).FindStringSubmatch(text)
	if claimed == nil {
		t.Fatal(`hub.yaml no longer says "<algorithm> by default" above key_algorithm; ` +
			"update this check with the new wording")
	}
	if claimed[1] != want {
		t.Errorf("hub.yaml says %s is the default for key_algorithm; the key table says %s", claimed[1], want)
	}

	// Any other algorithm the example names must be named as refused.
	// The comment above key_algorithm went on saying "ecdsa-p256 for a
	// shorter key" for a day after the hub stopped starting with it
	// (DIVERGENCE 5.789.2), and the check above, which reads only the
	// default, could not see that.
	for _, line := range strings.Split(text, "\n") {
		if !strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		for _, alg := range regexp.MustCompile(`ecdsa-p\d+`).FindAllString(line, -1) {
			if alg != want && !strings.Contains(line, "refused") {
				t.Errorf("hub.yaml offers %s, which the hub refuses: %q", alg, strings.TrimSpace(line))
			}
		}
	}

	set := regexp.MustCompile(`(?m)^key_algorithm:\s*(\S+)`).FindStringSubmatch(text)
	if set == nil {
		t.Fatal("hub.yaml sets no key_algorithm; the example no longer shows the default")
	}
	if set[1] != want {
		t.Errorf("hub.yaml sets key_algorithm: %s, which keeps a new hub off the default, %s", set[1], want)
	}
}
