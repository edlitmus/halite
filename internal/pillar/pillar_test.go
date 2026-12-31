package pillar

import (
	"fmt"
	"strings"
	"testing"

	"github.com/halostat/halostat/internal/state"
	"github.com/halostat/halostat/internal/target"
	"github.com/halostat/halostat/internal/template"
	"github.com/halostat/halostat/internal/value"
)

type memLoader map[string]string

func (m memLoader) Source(env, sls string) ([]byte, string, error) {
	src, ok := m[env+"|"+sls]
	if !ok {
		return nil, "", fmt.Errorf("%w: %s", state.ErrNotFound, sls)
	}
	return []byte(src), sls + ".sls", nil
}

func (m memLoader) Envs() []string { return []string{"base"} }

func (m memLoader) Templates(env string) template.Loader { return memTemplates{m, env} }

type memTemplates struct {
	m   memLoader
	env string
}

func (t memTemplates) Load(name string) (string, string, error) {
	if src, ok := t.m[t.env+"|"+name]; ok {
		return src, name, nil
	}
	return "", "", template.ErrNotFound
}

func compile(t *testing.T, files map[string]string, cfg Config) *Compiled {
	t.Helper()
	if cfg.NodeID == "" {
		cfg.NodeID = "web1.prod"
	}
	if cfg.Grains == nil {
		cfg.Grains = value.MapOf("os_family", "Debian", "os", "Ubuntu")
	}
	c := &Compiler{Loader: memLoader(files), Config: cfg}
	return c.Compile()
}

func mustCompile(t *testing.T, files map[string]string, cfg Config) *Compiled {
	t.Helper()
	out := compile(t, files, cfg)
	if err := out.Err(); err != nil {
		t.Fatalf("pillar compilation failed:\n%v", err)
	}
	return out
}

func get(t *testing.T, out *Compiled, path string) any {
	t.Helper()
	v, ok := value.Traverse(out.Pillar, path, ":")
	if !ok {
		t.Fatalf("%q did not resolve in %v", path, out.Pillar.StringKeys())
	}
	return v
}

func TestPillarTopMatchesAndMerges(t *testing.T) {
	files := map[string]string{
		"base|top": `
base:
  '*':
    - common
  'web*':
    - webserver
  'db*':
    - database
`,
		"base|common":    "shared: yes-value\ntimeout: 30\n",
		"base|webserver": "role: webserver\ntimeout: 60\n",
		"base|database":  "role: database\n",
	}
	out := mustCompile(t, files, Config{})
	if got := get(t, out, "role"); got != "webserver" {
		t.Errorf("role = %#v", got)
	}
	// A later source replaces a scalar.
	if got := get(t, out, "timeout"); got != int64(60) {
		t.Errorf("timeout = %#v; the later source should win", got)
	}
	if got := get(t, out, "shared"); got != "yes-value" {
		t.Errorf("shared = %#v", got)
	}
	// The database pillar was never delivered.
	if _, ok := value.Traverse(out.Pillar, "role", ":"); ok && get(t, out, "role") == "database" {
		t.Error("this node received the database pillar")
	}
}

// TestUntrustedGrainTargetingIsRefused is the control of SPEC section
// 12.4. A node controls its own grains, so without an allowlist it could
// claim `role: database` and be handed the database secrets.
func TestUntrustedGrainTargetingIsRefused(t *testing.T) {
	files := map[string]string{
		"base|top": `
base:
  'G@custom_role:database':
    - secrets
`,
		"base|secrets": "db_password: hunter2\n",
	}
	out := compile(t, files, Config{
		Grains: value.MapOf("custom_role", "database"),
	})
	if err := out.Err(); err == nil {
		t.Fatal("targeting on an untrusted grain must be refused")
	}
	msg := out.Err().Error()
	for _, want := range []string{"custom_role", "pillar_trusted_grains", "12.4"} {
		if !strings.Contains(msg, want) {
			t.Errorf("the refusal should mention %q:\n%s", want, msg)
		}
	}
	// And nothing was delivered.
	if out.Pillar.Len() != 0 {
		t.Errorf("the secret was delivered anyway: %v", out.Pillar.StringKeys())
	}
}

func TestTrustedGrainTargetingWorks(t *testing.T) {
	files := map[string]string{
		"base|top": "base:\n  'G@os_family:Debian':\n    - apt\n",
		"base|apt": "package_manager: apt\n",
	}
	out := mustCompile(t, files, Config{})
	if got := get(t, out, "package_manager"); got != "apt" {
		t.Errorf("package_manager = %#v", got)
	}
}

func TestAddingAGrainToTheAllowlistIsARecordedDecision(t *testing.T) {
	files := map[string]string{
		"base|top":     "base:\n  'G@custom_role:database':\n    - secrets\n",
		"base|secrets": "db_password: hunter2\n",
	}
	cfg := Config{
		Grains:        value.MapOf("custom_role", "database"),
		TrustedGrains: append(append([]string{}, TrustedGrains...), "custom_role"),
	}
	out := mustCompile(t, files, cfg)
	if got := get(t, out, "db_password"); got != "hunter2" {
		t.Errorf("db_password = %#v", got)
	}
	// The delivery is recorded, so an unexpected one is reconstructable.
	if len(out.Audit) != 1 {
		t.Fatalf("audit = %v", out.Audit)
	}
	a := out.Audit[0]
	if a.Basis != "grain" || !strings.Contains(a.String(), "secrets") {
		t.Errorf("audit entry = %s", a.String())
	}
}

// TestPillarCannotTargetOnPillar covers the other half of section 12.4:
// pillar does not exist yet while it is being compiled, and pretending it
// does produces an ordering-dependent result.
func TestPillarCannotTargetOnPillar(t *testing.T) {
	for _, expr := range []string{"I@role:database", "J@role:^data"} {
		files := map[string]string{
			"base|top":     "base:\n  '" + expr + "':\n    - secrets\n",
			"base|secrets": "db_password: hunter2\n",
		}
		out := compile(t, files, Config{})
		if err := out.Err(); err == nil {
			t.Errorf("%s should be refused", expr)
			continue
		}
		if !strings.Contains(out.Err().Error(), "not available while pillar is being compiled") {
			t.Errorf("%s: %v", expr, out.Err())
		}
	}
}

// TestHubAuthoritativeAttributesCannotBeForged is the escape hatch the
// allowlist leaves: an attribute the hub sets, exposed under `node:`,
// which the node has no way to influence.
func TestHubAuthoritativeAttributesCannotBeForged(t *testing.T) {
	files := map[string]string{
		"base|top":     "base:\n  'G@node:role:database':\n    - secrets\n",
		"base|secrets": "db_password: hunter2\n",
	}

	// A node that claims the role in its own grains gets nothing.
	out := mustCompile(t, files, Config{
		Grains: value.MapOf("node", value.MapOf("role", "database")),
	})
	if out.Pillar.Len() != 0 {
		t.Errorf("a node forged the attribute through its grains: %v", out.Pillar.StringKeys())
	}

	// The hub setting it delivers the secret.
	out = mustCompile(t, files, Config{
		NodeAttrs: value.MapOf("role", "database"),
	})
	if got := get(t, out, "db_password"); got != "hunter2" {
		t.Errorf("db_password = %#v", got)
	}
}

func TestPillarIncludeMergesBeneathTheIncludingFile(t *testing.T) {
	files := map[string]string{
		"base|top": "base:\n  '*':\n    - site\n",
		"base|site": `include:
  - defaults

port: 8080
`,
		"base|defaults": "port: 80\nhost: localhost\n",
	}
	out := mustCompile(t, files, Config{})
	if got := get(t, out, "port"); got != int64(8080) {
		t.Errorf("port = %#v; the including file's own key should win", got)
	}
	if got := get(t, out, "host"); got != "localhost" {
		t.Errorf("host = %#v", got)
	}
	// The include directive itself never becomes pillar data.
	if out.Pillar.Has("include") {
		t.Error("the include directive leaked into the pillar")
	}
}

func TestPillarRelativeInclude(t *testing.T) {
	files := map[string]string{
		"base|top":          "base:\n  '*':\n    - web.site\n",
		"base|web.site":     "include:\n  - .defaults\n\nport: 8080\n",
		"base|web.defaults": "host: localhost\n",
	}
	out := mustCompile(t, files, Config{})
	if got := get(t, out, "host"); got != "localhost" {
		t.Errorf("host = %#v", got)
	}
}

func TestPillarIncludeCycleIsReportedNotFatal(t *testing.T) {
	files := map[string]string{
		"base|top": "base:\n  '*':\n    - a\n",
		"base|a":   "include:\n  - b\n\nfrom_a: 1\n",
		"base|b":   "include:\n  - a\n\nfrom_b: 2\n",
	}
	out := mustCompile(t, files, Config{})
	var msg string
	for _, w := range out.Diags.Warnings() {
		msg += w.String()
	}
	if !strings.Contains(msg, "pillar include cycle") {
		t.Errorf("expected a cycle warning, got: %s", msg)
	}
	// Both files still contributed.
	if !out.Pillar.Has("from_a") || !out.Pillar.Has("from_b") {
		t.Errorf("pillar = %v", out.Pillar.StringKeys())
	}
}

func TestMergeStrategies(t *testing.T) {
	files := map[string]string{
		"base|top":    "base:\n  '*':\n    - first\n    - second\n",
		"base|first":  "nested:\n  a: 1\n  b: 2\nlist:\n  - x\n",
		"base|second": "nested:\n  b: 22\n  c: 3\nlist:\n  - y\n",
	}

	// smart and recurse deep merge mappings and replace lists.
	out := mustCompile(t, files, Config{Strategy: value.Smart})
	if got := get(t, out, "nested:a"); got != int64(1) {
		t.Errorf("smart nested:a = %#v", got)
	}
	if got := get(t, out, "nested:b"); got != int64(22) {
		t.Errorf("smart nested:b = %#v", got)
	}
	if got := get(t, out, "list"); len(got.([]any)) != 1 {
		t.Errorf("smart list = %#v; lists replace by default", got)
	}

	// pillar_merge_lists concatenates.
	out = mustCompile(t, files, Config{Strategy: value.Recurse, MergeLists: true})
	if got := get(t, out, "list"); len(got.([]any)) != 2 {
		t.Errorf("with merge_lists the list = %#v", got)
	}

	// aggregate concatenates too, and still deep merges mappings.
	out = mustCompile(t, files, Config{Strategy: value.Aggregate})
	if got := get(t, out, "list"); len(got.([]any)) != 2 {
		t.Errorf("aggregate list = %#v", got)
	}
	if got := get(t, out, "nested:a"); got != int64(1) {
		t.Errorf("aggregate nested:a = %#v", got)
	}

	// overwrite replaces a top-level key wholesale.
	out = mustCompile(t, files, Config{Strategy: value.Overwrite})
	if _, ok := value.Traverse(out.Pillar, "nested:a", ":"); ok {
		t.Error("overwrite should have replaced the whole nested mapping")
	}
	if got := get(t, out, "nested:c"); got != int64(3) {
		t.Errorf("overwrite nested:c = %#v", got)
	}
}

func TestPillarTemplateSeesGrainsAndThePartialPillar(t *testing.T) {
	files := map[string]string{
		"base|top":   "base:\n  '*':\n    - first\n    - second\n",
		"base|first": "family: {{ grains['os_family'] }}\n",
		// SPEC section 10.2.7: pillar.get inside pillar rendering resolves
		// against the partially built tree, in declaration order.
		"base|second": "derived: {{ pillar.get('family', 'unknown') }}-derived\n",
	}
	out := mustCompile(t, files, Config{})
	if got := get(t, out, "family"); got != "Debian" {
		t.Errorf("family = %#v", got)
	}
	if got := get(t, out, "derived"); got != "Debian-derived" {
		t.Errorf("derived = %#v; the partial pillar should be visible", got)
	}
}

func TestMissingPillarSLSIsAnError(t *testing.T) {
	files := map[string]string{
		"base|top": "base:\n  '*':\n    - absent\n",
	}
	out := compile(t, files, Config{})
	if out.Err() == nil || !strings.Contains(out.Err().Error(), "absent") {
		t.Errorf("err = %v", out.Err())
	}
}

func TestNoTopFileDeliversNothing(t *testing.T) {
	// A pillar tree with no top file is a legitimate configuration, not
	// an error: a node simply has no pillar.
	out := mustCompile(t, map[string]string{}, Config{})
	if out.Pillar.Len() != 0 {
		t.Errorf("pillar = %v", out.Pillar.StringKeys())
	}
	if len(out.Audit) != 0 {
		t.Errorf("audit = %v", out.Audit)
	}
}

func TestMalformedPillarIsReported(t *testing.T) {
	cases := []struct {
		files map[string]string
		want  string
	}{
		{map[string]string{"base|top": "- notamapping\n"}, "must hold a mapping of environments"},
		{map[string]string{"base|top": "base: notamapping\n"}, "must hold a mapping of target expressions"},
		{map[string]string{"base|top": "base:\n  '*': notalist\n"}, "must hold a list of SLS names"},
		{
			map[string]string{
				"base|top":    "base:\n  '*':\n    - scalar\n",
				"base|scalar": "just a string\n",
			},
			"must hold a mapping",
		},
	}
	for _, c := range cases {
		out := compile(t, c.files, Config{})
		if out.Err() == nil || !strings.Contains(out.Err().Error(), c.want) {
			t.Errorf("expected %q, got: %v", c.want, out.Err())
		}
	}
}

// The grains a target consults come from the compiler, not from reading
// the expression's text.
//
// The text reader this replaces got two of these wrong: it ended a name
// at `:` or a space, so the parenthesised case named the grain
// `fips_mode)`, and it could not see inside a nodegroup at all.
// DIVERGENCE 5.136.
func TestTheGrainsATargetConsultsComeFromTheCompiler(t *testing.T) {
	groups := target.Nodegroups{
		"dbservers": "G@role:db",
		"nested":    "N@dbservers and G@env:prod",
	}
	cases := map[string][]string{
		"G@os_family:Debian":         {"os_family"},
		"P@osrelease:^22":            {"osrelease"},
		"G@a:1 and G@b:2":            {"a", "b"},
		"web*":                       nil,
		"G@custom and not P@other:x": {"custom", "other"},
		"not (G@fips_mode)":          {"fips_mode"},
		"N@dbservers":                {"role"},
		"not N@dbservers":            {"role"},
		"N@nested":                   {"role", "env"},
	}
	for expr, want := range cases {
		matcher, err := target.CompileAuto(expr, groups)
		if err != nil {
			t.Errorf("%q: %v", expr, err)
			continue
		}
		var got []string
		for _, term := range matcher.Terms() {
			switch term.Kind {
			case target.Grain, target.GrainRegex:
				got = append(got, term.Key)
			}
		}
		if len(got) != len(want) {
			t.Errorf("%q -> %v, want %v", expr, got, want)
			continue
		}
		for i := range want {
			if got[i] != want[i] {
				t.Errorf("%q -> %v, want %v", expr, got, want)
				break
			}
		}
	}
}

func TestAuditRecordsEveryDelivery(t *testing.T) {
	files := map[string]string{
		"base|top": `
base:
  '*':
    - common
  'web*':
    - webserver
`,
		"base|common":    "a: 1\n",
		"base|webserver": "b: 2\n",
	}
	out := mustCompile(t, files, Config{})
	if len(out.Audit) != 2 {
		t.Fatalf("audit = %v, want one entry per matched target", out.Audit)
	}
	// Each entry names the environment, the expression, the basis, and
	// what it delivered, so an unexpected secret is reconstructable.
	for _, a := range out.Audit {
		if a.Env == "" || a.Target == "" || a.Basis == "" || len(a.SLS) == 0 {
			t.Errorf("incomplete audit entry: %+v", a)
		}
	}
	if len(out.SLS) != 2 {
		t.Errorf("contributing files = %v", out.SLS)
	}
}

func TestIgnoreMissingSkipsAbsentPillarFiles(t *testing.T) {
	// A tree that names a pillar file per host and ships only some of
	// them is why Salt has this. Without it the whole pillar fails to
	// compile on every host that is missing one, which is most of them.
	files := map[string]string{
		"base|top": `
base:
  '*':
    - present
    - absent
    - ignore_missing: True
`,
		"base|present": "present_key: value\n",
	}
	out := mustCompile(t, files, Config{})
	if v, _ := out.Pillar.Get("present_key"); v != "value" {
		t.Errorf("the present file should still be merged: %v", v)
	}
	if _, ok := out.Pillar.Get("absent"); ok {
		t.Error("the absent file contributed a key")
	}

	// Without the directive the same tree is an error, which is Salt's
	// behaviour too and the reason the directive exists.
	delete(files, "base|top")
	files["base|top"] = `
base:
  '*':
    - present
    - absent
`
	if err := compile(t, files, Config{}).Err(); err == nil {
		t.Error("a missing pillar file without ignore_missing should be an error")
	}
}

func TestIgnoreMissingDoesNotCoverIncludes(t *testing.T) {
	// The top file says "some of these may not exist here". An include
	// inside a file that does exist names something its author knew
	// about, so a missing one is still a defect.
	out := compile(t, map[string]string{
		"base|top": `
base:
  '*':
    - present
    - ignore_missing: True
`,
		"base|present": "include:\n  - nosuchfile\n\nk: v\n",
	}, Config{})
	if err := out.Err(); err == nil {
		t.Error("a missing include should be reported even under ignore_missing")
	}
}

// TestPillarTopHonoursTheMatchDirective covers a silence, not an error.
// The state top read `- match: grain` and the pillar top did not, so a
// pillar targeted `nodename:host` was compiled as a glob against the node
// id, matched nothing, and the file was simply absent. Nothing was
// reported, because "no target matched" is a legitimate outcome.
func TestPillarTopHonoursTheMatchDirective(t *testing.T) {
	files := map[string]string{
		"base|top": `
base:
  '*':
    - common
  'role:web':
    - match: grain
    - hostspecific
`,
		"base|common":       "common_key: here\n",
		"base|hostspecific": "host_key: matched\n",
	}
	cfg := Config{
		Grains:        value.MapOf("role", "web"),
		TrustedGrains: []string{"role"},
	}
	out := mustCompile(t, files, cfg)
	if v, _ := out.Pillar.Get("host_key"); v != "matched" {
		t.Errorf("the grain-targeted file was not merged: %v", out.Pillar)
	}
	if v, _ := out.Pillar.Get("common_key"); v != "here" {
		t.Errorf("the glob-targeted file was not merged: %v", out.Pillar)
	}

	// The same expression without the directive is a glob against the
	// node id, and matches nothing.
	files["base|top"] = `
base:
  'role:web':
    - hostspecific
`
	plain := mustCompile(t, files, cfg)
	if _, ok := plain.Pillar.Get("host_key"); ok {
		t.Error("without `match: grain` the expression is a glob and should not match")
	}
}

// TestAnUntrustedGrainTargetIsReported is the other half. A pillar target
// sees only the trusted grains, so an untrusted one matches nothing —
// which used to happen silently, because the permission check looked for
// a G@ sigil and `- match: grain` does not use one.
func TestAnUntrustedGrainTargetIsReported(t *testing.T) {
	files := map[string]string{
		"base|top": `
base:
  'role:web':
    - match: grain
    - hostspecific
`,
		"base|hostspecific": "host_key: matched\n",
	}
	out := compile(t, files, Config{Grains: value.MapOf("role", "web")})
	err := out.Err()
	if err == nil {
		t.Fatal("targeting on an untrusted grain should be reported")
	}
	for _, want := range []string{"role", "pillar_trusted_grains", "12.4"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the error should mention %q: %v", want, err)
		}
	}
}

// A nodegroup cannot smuggle an untrusted grain past SPEC 12.4.
//
// The rule was enforced against the expression's text, and a nodegroup's
// expansion happens inside the compiler, after the text was read. So
// `G@role:db` was refused and `N@dbservers` -- defined as exactly that --
// was not.
//
// The negated form is the one that hurt. A pillar target evaluates against
// the trusted grains alone, so an untrusted term is always false and `not
// <false>` is true everywhere: a secret written for everything *except*
// the database hosts was delivered to the database hosts, with no
// diagnostic. Both directions are asserted here, because a fix that
// refused the group but still allowed the negation would pass a test that
// only checked the first. DIVERGENCE 5.136.
func TestANodegroupCannotHideAnUntrustedGrain(t *testing.T) {
	secret := map[string]string{
		"base|secret": "password: hunter2\n",
	}
	withTop := func(top string) map[string]string {
		files := map[string]string{"base|top": top}
		for k, v := range secret {
			files[k] = v
		}
		return files
	}
	dbNode := Config{
		NodeID:     "db1.prod",
		Grains:     value.MapOf("role", "db", "os", "Ubuntu"),
		Nodegroups: target.Nodegroups{"dbservers": "G@role:db", "notdb": "not G@role:db"},
	}

	// Spelled directly: refused, as it always was.
	direct := compile(t, withTop("base:\n  'G@role:db':\n    - secret\n"), dbNode)
	if direct.Err() == nil {
		t.Fatal("an untrusted grain spelled directly was permitted")
	}

	// Through a nodegroup: must be refused the same way, and must name
	// the grain rather than the group, because the grain is what the
	// operator has to act on.
	group := compile(t, withTop("base:\n  'N@dbservers':\n    - secret\n"), dbNode)
	if group.Err() == nil {
		t.Fatal("a nodegroup carried an untrusted grain past the check")
	}
	if !strings.Contains(group.Err().Error(), "role") {
		t.Errorf("the refusal does not name the grain: %v", group.Err())
	}

	// Negated, which is the case that delivered the secret.
	negated := compile(t, withTop("base:\n  'N@notdb':\n    - secret\n"), dbNode)
	if negated.Err() == nil {
		t.Fatal("a negated untrusted grain inside a nodegroup was permitted")
	}
	if _, ok := value.Traverse(negated.Pillar, "password", ":"); ok {
		t.Error("the excluded host received the secret")
	}
}

// A nodegroup made of trusted grains still works, and is filed as a grain
// match rather than as a glob.
func TestANodegroupOfTrustedGrainsIsPermittedAndFiledAsOne(t *testing.T) {
	files := map[string]string{
		"base|top":    "base:\n  'N@ubuntu':\n    - common\n",
		"base|common": "shared: delivered\n",
	}
	out := mustCompile(t, files, Config{
		NodeID:     "web1.prod",
		Grains:     value.MapOf("os", "Ubuntu", "os_family", "Debian"),
		Nodegroups: target.Nodegroups{"ubuntu": "G@os:Ubuntu"},
	})
	if got := get(t, out, "shared"); got != "delivered" {
		t.Errorf("shared = %#v", got)
	}
	if len(out.Audit) != 1 {
		t.Fatalf("expected one audit entry, got %d", len(out.Audit))
	}
	// The basis is what the delivery was actually decided by. It read
	// "glob" for a nodegroup, because the text carried no sigil -- so the
	// record of a grain-based delivery said it was a name match.
	if out.Audit[0].Basis != "grain" {
		t.Errorf("a delivery decided by a grain is filed as %q", out.Audit[0].Basis)
	}
}

// The pillar top file and each pillar file reach OnRendered, rendered.
// DIVERGENCE 5.261.
func TestOnRenderedSeesThePillarTopAndFiles(t *testing.T) {
	seen := map[string]string{}
	mustCompile(t, map[string]string{
		"base|top":    "base:\n  '*':\n    - common\n",
		"base|common": "{% set port = 5432 %}\ndb_port: {{ port }}\n",
	}, Config{OnRendered: func(file, sls string, pipeline []string, text string) {
		seen[sls] = text
	}})
	if !strings.Contains(seen["top"], "- common") {
		t.Errorf("the top file's rendered output = %q", seen["top"])
	}
	if !strings.Contains(seen["common"], "db_port: 5432") {
		t.Errorf("common's rendered output = %q", seen["common"])
	}
}

// A subnet term is refused in a pillar top file, plain or negated, spelled
// with S@ or as `- match: ipcidr`, directly or inside a nodegroup.
//
// `S@` reads the ipv4 and ipv6 grains, which the node reports about
// itself, and which are not in the trusted set a pillar target is
// evaluated against. So the term is false on every node, and its negation
// is true on every node: `not S@10.0.0.0/8`, written to deliver a pillar
// only to hosts outside 10/8, delivered it to 10.0.5.9 as well. Trusting
// the address grains would not fix it, because a node that controls its
// own grains controls them too. The same shape as DIVERGENCE 5.136, with
// a kind the check had no case for. DIVERGENCE 5.329.
func TestASubnetTargetIsRefused(t *testing.T) {
	inside := Config{
		NodeID:     "web1.prod",
		Grains:     value.MapOf("os", "Ubuntu", "ipv4", []any{"10.0.5.9"}),
		Nodegroups: target.Nodegroups{"outside": "not S@10.0.0.0/8", "inside": "S@10.0.0.0/8"},
	}
	for _, tc := range []struct{ name, top string }{
		{"negated", "base:\n  'not S@10.0.0.0/8':\n    - secret\n"},
		{"plain", "base:\n  'S@10.0.0.0/8':\n    - secret\n"},
		{"address", "base:\n  'S@10.0.5.9':\n    - secret\n"},
		{"in a compound", "base:\n  'G@os:Ubuntu and not S@10.0.0.0/8':\n    - secret\n"},
		{"match directive", "base:\n  '10.0.0.0/8':\n    - match: ipcidr\n    - secret\n"},
		{"negated nodegroup", "base:\n  'N@outside':\n    - secret\n"},
		{"nodegroup", "base:\n  'N@inside':\n    - secret\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := compile(t, map[string]string{
				"base|top":    tc.top,
				"base|secret": "password: hunter2\n",
			}, inside)
			// Delivery first, so that a failure says which of the two
			// went wrong: a permitted term, or a permitted term that
			// also delivered.
			if _, ok := value.Traverse(out.Pillar, "password", ":"); ok {
				t.Error("the pillar was delivered to a node inside 10/8")
			}
			err := out.Err()
			if err == nil {
				t.Fatal("a subnet target was permitted in a pillar top file")
			}
			for _, want := range []string{"S@", "node:", "12.4"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("the refusal should mention %q: %v", want, err)
				}
			}
		})
	}

	// A trusted-grain target beside it is unaffected.
	ok := mustCompile(t, map[string]string{
		"base|top":    "base:\n  'G@os:Ubuntu':\n    - secret\n",
		"base|secret": "password: hunter2\n",
	}, inside)
	if got := get(t, ok, "password"); got != "hunter2" {
		t.Errorf("password = %#v", got)
	}
}
