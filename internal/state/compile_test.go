package state

import (
	"fmt"
	"strings"
	"testing"

	"github.com/halostat/halostat/internal/signature"
	"github.com/halostat/halostat/internal/template"
	"github.com/halostat/halostat/internal/value"
)

// mapLoader serves SLS files from memory, keyed by "env|sls".
type mapLoader struct {
	files map[string]string
	envs  []string
}

func newLoader(files map[string]string, envs ...string) *mapLoader {
	if len(envs) == 0 {
		envs = []string{"base"}
	}
	return &mapLoader{files: files, envs: envs}
}

func (m *mapLoader) Source(env, sls string) ([]byte, string, error) {
	if src, ok := m.files[env+"|"+sls]; ok {
		return []byte(src), env + "/" + strings.ReplaceAll(sls, ".", "/") + ".sls", nil
	}
	return nil, "", fmt.Errorf("%w: %s", ErrNotFound, sls)
}

func (m *mapLoader) Envs() []string { return m.envs }

func (m *mapLoader) Templates(env string) template.Loader { return templateFiles{m, env} }

type templateFiles struct {
	m   *mapLoader
	env string
}

func (t templateFiles) Load(name string) (string, string, error) {
	if src, ok := t.m.files[t.env+"|"+name]; ok {
		return src, name, nil
	}
	return "", "", template.ErrNotFound
}

// testRegistry is a small state module registry covering the modules the
// compiler tests declare.
func testRegistry() *signature.Registry {
	r := signature.NewRegistry()
	r.Add(
		signature.Signature{Module: "pkg", Function: "installed", Mutates: true, Params: []signature.Param{
			{Name: "name", Type: signature.String},
			{Name: "version", Type: signature.String},
			{Name: "pkgs", Type: signature.List},
			{Name: "refresh", Type: signature.Bool},
		}},
		signature.Signature{Module: "test", Function: "ineffective", Mutates: true, Params: []signature.Param{
			{Name: "name", Type: signature.String},
			{Name: "pointless", Type: signature.Any, Ineffective: "there is nothing behind it"},
		}},
		signature.Signature{Module: "pkg", Function: "removed", Mutates: true, Params: []signature.Param{
			{Name: "name", Type: signature.String},
		}},
		signature.Signature{Module: "file", Function: "managed", Mutates: true, Params: []signature.Param{
			{Name: "name", Type: signature.Path},
			{Name: "source", Type: signature.String},
			{Name: "mode", Type: signature.Mode},
			{Name: "user", Type: signature.String},
			{Name: "contents", Type: signature.String},
			{Name: "template", Type: signature.String},
			{Name: "context", Type: signature.Map},
		}},
		signature.Signature{Module: "file", Function: "directory", Mutates: true, Params: []signature.Param{
			{Name: "name", Type: signature.Path},
			{Name: "mode", Type: signature.Mode},
		}},
		signature.Signature{Module: "service", Function: "running", Mutates: true, Params: []signature.Param{
			{Name: "name", Type: signature.String},
			{Name: "enable", Type: signature.Bool},
		}},
		signature.Signature{Module: "cmd", Function: "run", Mutates: true, ArbitraryCode: true,
			TestMode: signature.TestUnreliable, Params: []signature.Param{
				{Name: "name", Type: signature.String},
			}},
		signature.Signature{Module: "test", Function: "nop", Params: []signature.Param{
			{Name: "name", Type: signature.String},
		}},
	)
	return r
}

func compile(t *testing.T, files map[string]string, names ...string) *Compiled {
	t.Helper()
	return compileWith(t, files, Config{NodeID: "web1.prod"}, names...)
}

func compileWith(t *testing.T, files map[string]string, cfg Config, names ...string) *Compiled {
	t.Helper()
	if cfg.Grains == nil {
		cfg.Grains = value.MapOf("os_family", "Debian", "os", "Ubuntu")
	}
	c := &Compiler{Loader: newLoader(files), Registry: testRegistry(), Config: cfg}
	if len(names) == 0 {
		return c.CompileHighstate()
	}
	return c.CompileSLS(names)
}

func mustCompile(t *testing.T, files map[string]string, names ...string) *Compiled {
	t.Helper()
	out := compile(t, files, names...)
	if err := out.Err(); err != nil {
		t.Fatalf("compilation failed:\n%v", err)
	}
	return out
}

// runOrder renders the low state as a readable sequence of IDs.
func runOrder(c *Compiled) []string {
	out := make([]string, len(c.Low))
	for i, ch := range c.Low {
		out[i] = ch.ID
	}
	return out
}

func errText(c *Compiled) string {
	if err := c.Err(); err != nil {
		return err.Error()
	}
	return ""
}

// ---- declaration forms, SPEC section 11.1 ----

func TestDeclarationForms(t *testing.T) {
	files := map[string]string{
		"base|web": `
list_form:
  pkg.installed:
    - name: nginx
    - version: '1.24'

dict_form:
  pkg.installed:
    name: apache2

split_form:
  pkg:
    - installed
    - name: haproxy

name_defaults_to_id:
  test.nop: []
`,
	}
	out := mustCompile(t, files, "web")
	if len(out.Low) != 4 {
		t.Fatalf("got %d chunks, want 4: %v", len(out.Low), runOrder(out))
	}
	byID := map[string]*Chunk{}
	for _, ch := range out.Low {
		byID[ch.ID] = ch
	}
	if got, _ := byID["list_form"].Args.Get("version"); got != "1.24" {
		t.Errorf("list form version = %#v", got)
	}
	if byID["dict_form"].Name != "apache2" {
		t.Errorf("dict form name = %q", byID["dict_form"].Name)
	}
	if byID["split_form"].Fun != "installed" || byID["split_form"].Name != "haproxy" {
		t.Errorf("split form = %+v", byID["split_form"])
	}
	if byID["name_defaults_to_id"].Name != "name_defaults_to_id" {
		t.Errorf("name should default to the ID, got %q", byID["name_defaults_to_id"].Name)
	}
}

func TestLowStateKeyFormatIsPreserved(t *testing.T) {
	// Ugly and load-bearing: every dashboard and returner parses it.
	files := map[string]string{"base|web": "nginx_installed:\n  pkg.installed:\n    - name: nginx\n"}
	out := mustCompile(t, files, "web")
	if got := out.Low[0].Key(); got != "pkg_|-nginx_installed_|-nginx_|-installed" {
		t.Errorf("low state key = %q", got)
	}
}

func TestNamesExpansion(t *testing.T) {
	files := map[string]string{
		"base|web": `
tools:
  pkg.installed:
    - names:
      - curl
      - jq
    - refresh: true
`,
	}
	out := mustCompile(t, files, "web")
	if len(out.Low) != 2 {
		t.Fatalf("names should expand to one chunk per name, got %d", len(out.Low))
	}
	for i, want := range []string{"curl", "jq"} {
		if out.Low[i].Name != want {
			t.Errorf("chunk %d name = %q, want %q", i, out.Low[i].Name, want)
		}
		if got, _ := out.Low[i].Args.Get("refresh"); got != true {
			t.Errorf("chunk %d lost the shared argument", i)
		}
		if got, _ := out.Low[i].Args.Get("name"); got != want {
			t.Errorf("chunk %d name argument = %#v", i, got)
		}
	}
}

func TestNamesWithPerNameArguments(t *testing.T) {
	files := map[string]string{
		"base|web": `
sites:
  file.managed:
    - names:
      - /etc/a.conf:
          mode: '0600'
      - /etc/b.conf
    - user: root
`,
	}
	out := mustCompile(t, files, "web")
	if len(out.Low) != 2 {
		t.Fatalf("got %d chunks", len(out.Low))
	}
	if got, _ := out.Low[0].Args.Get("mode"); got != "0600" {
		t.Errorf("per-name argument lost: %#v", got)
	}
	if got, _ := out.Low[1].Args.Get("user"); got != "root" {
		t.Errorf("shared argument lost: %#v", got)
	}
	if out.Low[1].Name != "/etc/b.conf" {
		t.Errorf("name = %q", out.Low[1].Name)
	}
}

// ---- include, extend, exclude ----

func TestIncludeIsDepthFirst(t *testing.T) {
	files := map[string]string{
		"base|top_level": "include:\n  - dep\n\nlast:\n  test.nop: []\n",
		"base|dep":       "first:\n  test.nop: []\n",
	}
	out := mustCompile(t, files, "top_level")
	if got := runOrder(out); got[0] != "first" || got[1] != "last" {
		t.Errorf("include order = %v; an included file's states come first", got)
	}
}

func TestRelativeInclude(t *testing.T) {
	files := map[string]string{
		"base|web.nginx":  "include:\n  - .common\n\nn:\n  test.nop: []\n",
		"base|web.common": "c:\n  test.nop: []\n",
	}
	out := mustCompile(t, files, "web.nginx")
	if got := runOrder(out); len(got) != 2 || got[0] != "c" {
		t.Errorf("relative include did not resolve: %v", got)
	}
}

// TestIncludeCycleReportsThePath covers SPEC section 11.2 step 3, which
// asks for the cycle path to be reported. It is a warning rather than an
// error: mutual includes exist in trees that work today, because Salt's
// visited set absorbs them silently, and the useful half of the change is
// making the cycle visible without breaking those trees.
func TestIncludeCycleReportsThePath(t *testing.T) {
	files := map[string]string{
		"base|a": "include:\n  - b\n\naa:\n  test.nop: []\n",
		"base|b": "include:\n  - a\n\nbb:\n  test.nop: []\n",
	}
	out := compile(t, files, "a")
	if err := out.Err(); err != nil {
		t.Fatalf("a mutual include should still compile: %v", err)
	}
	var msg string
	for _, w := range out.Diags.Warnings() {
		msg += w.String() + "\n"
	}
	if !strings.Contains(msg, "include cycle") {
		t.Fatalf("expected a cycle warning, got:\n%s", msg)
	}
	if !strings.Contains(msg, "a -> b -> a") {
		t.Errorf("the cycle should be printed as a path: %s", msg)
	}
	// Both files' states are still compiled.
	if got := runOrder(out); len(got) != 2 {
		t.Errorf("run = %v, want both states", got)
	}
}

func TestDuplicateIDNamesBothFiles(t *testing.T) {
	files := map[string]string{
		"base|one": "include:\n  - two\n\nshared:\n  test.nop: []\n",
		"base|two": "shared:\n  test.nop: []\n",
	}
	out := compile(t, files, "one")
	msg := errText(out)
	if !strings.Contains(msg, "duplicate state ID") {
		t.Fatalf("expected a duplicate ID error, got:\n%s", msg)
	}
	if !strings.Contains(msg, "two") || !strings.Contains(msg, "one") {
		t.Errorf("the error should name both files: %s", msg)
	}
}

func TestExtendMergesAndAppends(t *testing.T) {
	files := map[string]string{
		"base|site": `
include:
  - web

extend:
  nginx_conf:
    file.managed:
      - user: www-data
      - require:
        - pkg: extra_pkg

extra_pkg:
  pkg.installed:
    - name: extra
`,
		"base|web": `
nginx_conf:
  file.managed:
    - name: /etc/nginx.conf
    - mode: '0644'
    - require:
      - pkg: base_pkg

base_pkg:
  pkg.installed:
    - name: nginx
`,
	}
	out := mustCompile(t, files, "site")
	var conf *Chunk
	for _, ch := range out.Low {
		if ch.ID == "nginx_conf" {
			conf = ch
		}
	}
	if conf == nil {
		t.Fatal("nginx_conf is missing")
	}
	// A scalar the extend supplies is added.
	if got, _ := conf.Args.Get("user"); got != "www-data" {
		t.Errorf("extend did not add user: %#v", got)
	}
	// A scalar the original set survives.
	if got, _ := conf.Args.Get("mode"); got != "0644" {
		t.Errorf("extend clobbered mode: %#v", got)
	}
	// A list is appended rather than replaced, which is what makes the
	// idiomatic extend-plus-require work. One `require` argument is one
	// requisite holding both references.
	if len(conf.Reqs) != 1 {
		t.Fatalf("requisites = %d, want one require argument", len(conf.Reqs))
	}
	if len(conf.Reqs[0].Refs) != 2 {
		t.Fatalf("references = %d, want the original plus the extended one", len(conf.Reqs[0].Refs))
	}
	if len(conf.Reqs[0].Resolved) != 2 {
		t.Fatalf("resolved = %d, want both", len(conf.Reqs[0].Resolved))
	}
}

func TestExtendUnknownIDIsAnError(t *testing.T) {
	files := map[string]string{
		"base|web": "extend:\n  nope:\n    test.nop: []\n\nreal:\n  test.nop: []\n",
	}
	out := compile(t, files, "web")
	if !strings.Contains(errText(out), "extend names") {
		t.Errorf("expected an error naming the missing ID:\n%s", errText(out))
	}
}

func TestExtendCanAddANewModule(t *testing.T) {
	files := map[string]string{
		"base|site": `
include:
  - web

extend:
  nginx:
    service.running:
      - enable: true
`,
		"base|web": "nginx:\n  pkg.installed:\n    - name: nginx\n",
	}
	out := mustCompile(t, files, "site")
	if len(out.Low) != 2 {
		t.Fatalf("extend should have added a second chunk, got %v", runOrder(out))
	}
}

func TestExclude(t *testing.T) {
	files := map[string]string{
		"base|site": `
include:
  - web
  - db

exclude:
  - sls: db
  - id: optional_thing

keep:
  test.nop: []
`,
		"base|web": "web_state:\n  test.nop: []\noptional_thing:\n  test.nop: []\n",
		"base|db":  "db_state:\n  test.nop: []\n",
	}
	out := mustCompile(t, files, "site")
	got := runOrder(out)
	for _, gone := range []string{"db_state", "optional_thing"} {
		for _, id := range got {
			if id == gone {
				t.Errorf("%s should have been excluded, got %v", gone, got)
			}
		}
	}
	if len(got) != 2 {
		t.Errorf("run = %v, want web_state and keep", got)
	}
}

// ---- requisites, SPEC section 11.3 ----

func TestRequisiteOrdersTheRun(t *testing.T) {
	files := map[string]string{
		"base|web": `
conf:
  file.managed:
    - name: /etc/nginx.conf
    - require:
      - pkg: install

install:
  pkg.installed:
    - name: nginx
`,
	}
	out := mustCompile(t, files, "web")
	if got := runOrder(out); got[0] != "install" || got[1] != "conf" {
		t.Errorf("run order = %v; the requisite target must run first", got)
	}
}

func TestAllRequisiteKindsParse(t *testing.T) {
	kinds := []string{
		"require", "require_any", "watch", "watch_any",
		"onchanges", "onchanges_any", "onfail", "onfail_any", "onfail_all",
		"prereq", "use", "listen",
	}
	for _, kind := range kinds {
		files := map[string]string{
			"base|web": fmt.Sprintf(`
target:
  pkg.installed:
    - name: nginx

dependent:
  service.running:
    - name: nginx
    - %s:
      - pkg: target
`, kind),
		}
		out := compile(t, files, "web")
		if err := out.Err(); err != nil {
			t.Errorf("%s failed to compile: %v", kind, err)
			continue
		}
		var dep *Chunk
		for _, ch := range out.Low {
			if ch.ID == "dependent" {
				dep = ch
			}
		}
		if dep == nil || len(dep.Reqs) != 1 {
			t.Errorf("%s: requisites = %+v", kind, dep)
			continue
		}
		if dep.Reqs[0].Kind.String() != kind {
			t.Errorf("%s parsed as %s", kind, dep.Reqs[0].Kind)
		}
		if len(dep.Reqs[0].Resolved) != 1 {
			t.Errorf("%s did not resolve", kind)
		}
	}
}

func TestInverseRequisitesResolveIntoForwardForm(t *testing.T) {
	files := map[string]string{
		"base|web": `
install:
  pkg.installed:
    - name: nginx
    - require_in:
      - file: conf

conf:
  file.managed:
    - name: /etc/nginx.conf
`,
	}
	out := mustCompile(t, files, "web")
	if got := runOrder(out); got[0] != "install" || got[1] != "conf" {
		t.Errorf("run order = %v; require_in must order the run", got)
	}
	var conf *Chunk
	for _, ch := range out.Low {
		if ch.ID == "conf" {
			conf = ch
		}
	}
	if len(conf.Reqs) != 1 || conf.Reqs[0].Kind != Require {
		t.Errorf("the inverse form should have become a forward require on conf: %+v", conf.Reqs)
	}
}

func TestRequisiteTargetForms(t *testing.T) {
	files := map[string]string{
		"base|other": "in_other_sls:\n  test.nop: []\n",
		"base|web": `
include:
  - other

install:
  pkg.installed:
    - name: nginx

by_module_and_id:
  test.nop:
    - require:
      - pkg: install

by_id_alone:
  test.nop:
    - require:
      - install

by_explicit_id:
  test.nop:
    - require:
      - id: install

by_sls:
  test.nop:
    - require:
      - sls: other
`,
	}
	out := mustCompile(t, files, "web")
	for _, ch := range out.Low {
		if !strings.HasPrefix(ch.ID, "by_") {
			continue
		}
		if len(ch.Reqs) != 1 || len(ch.Reqs[0].Resolved) == 0 {
			t.Errorf("%s did not resolve its requisite: %+v", ch.ID, ch.Reqs)
		}
	}
}

// A bare name that several modules declare depends on all of them.
//
// Writing several states under one ID is ordinary Salt — an archive
// fetched by `cmd.run` and unpacked by `archive.extracted` under one
// name is a shape real trees use — and a requisite naming that ID means
// all of it. Salt normalises a bare name to an `id` requisite and
// resolves it against a *set* of chunks, so both halves are waited for.
//
// This used to refuse it as ambiguous, on the reasoning that picking one
// silently is how a requisite guards the wrong state. That reasoning was
// sound and the conclusion was not: the answer is not one of them, it is
// all of them, and refusing stopped an estate's tree compiling.
//
// Checked against Salt on the same host, by failing only the second of
// the two chunks: the dependent was blocked with "One or more requisite
// failed", which is only possible if the requisite bound to both.
func TestABareRequisiteDependsOnEveryModuleThatDeclaresTheID(t *testing.T) {
	files := map[string]string{
		"base|web": `
nginx:
  pkg.installed:
    - name: nginx
  service.running:
    - name: nginx

dependent:
  test.nop:
    - require:
      - nginx
`,
	}
	out := compile(t, files, "web")
	if msg := errText(out); msg != "" {
		t.Fatalf("a bare requisite naming two modules was refused:\n%s", msg)
	}
	var dependent *Chunk
	for _, ch := range out.Low {
		if ch.ID == "dependent" {
			dependent = ch
		}
	}
	if dependent == nil {
		t.Fatal("the dependent chunk is missing from the low state")
	}
	if len(dependent.Reqs) != 1 {
		t.Fatalf("dependent has %d requisites, want 1", len(dependent.Reqs))
	}
	resolved := dependent.Reqs[0].Resolved
	if len(resolved) != 2 {
		t.Fatalf("the requisite resolved to %d chunks, want both", len(resolved))
	}
	got := map[string]bool{}
	for _, i := range resolved {
		got[out.Low[i].State] = true
	}
	for _, want := range []string{"pkg", "service"} {
		if !got[want] {
			t.Errorf("the requisite does not cover the %s chunk", want)
		}
	}
}

func TestUnresolvedRequisiteIsAnError(t *testing.T) {
	files := map[string]string{
		"base|web": "a:\n  test.nop:\n    - require:\n      - pkg: nope\n",
	}
	if !strings.Contains(errText(compile(t, files, "web")), "not declared in this run") {
		t.Errorf("an unresolved requisite must be reported:\n%s", errText(compile(t, files, "web")))
	}
}

func TestUseInheritsArguments(t *testing.T) {
	files := map[string]string{
		"base|web": `
template_state:
  file.managed:
    - name: /etc/a.conf
    - user: root
    - mode: '0644'

derived:
  file.managed:
    - name: /etc/b.conf
    - mode: '0600'
    - use:
      - file: template_state
`,
	}
	out := mustCompile(t, files, "web")
	var derived *Chunk
	for _, ch := range out.Low {
		if ch.ID == "derived" {
			derived = ch
		}
	}
	if got, _ := derived.Args.Get("user"); got != "root" {
		t.Errorf("use did not inherit user: %#v", got)
	}
	// The deriving state's own argument wins.
	if got, _ := derived.Args.Get("mode"); got != "0600" {
		t.Errorf("use overwrote an explicit argument: %#v", got)
	}
	// Identity is never inherited.
	if derived.Name != "/etc/b.conf" {
		t.Errorf("use overwrote the name: %q", derived.Name)
	}
}

// ---- ordering, SPEC section 11.4 ----

func TestUnconstrainedStatesRunInDeclarationOrder(t *testing.T) {
	// Existing trees rely on this far more than they should.
	files := map[string]string{
		"base|web": "third:\n  test.nop: []\nfirst:\n  test.nop: []\nsecond:\n  test.nop: []\n",
	}
	out := mustCompile(t, files, "web")
	want := []string{"third", "first", "second"}
	if got := runOrder(out); !equal(got, want) {
		t.Errorf("run order = %v, want declaration order %v", got, want)
	}
}

func TestExplicitOrder(t *testing.T) {
	files := map[string]string{
		"base|web": `
c:
  test.nop:
    - order: last
a:
  test.nop: []
b:
  test.nop:
    - order: 1
`,
	}
	out := mustCompile(t, files, "web")
	want := []string{"b", "a", "c"}
	if got := runOrder(out); !equal(got, want) {
		t.Errorf("run order = %v, want %v", got, want)
	}
}

func TestRequisiteCyclePrintsThePath(t *testing.T) {
	files := map[string]string{
		"base|web": `
a:
  test.nop:
    - require:
      - test: c
b:
  test.nop:
    - watch:
      - test: a
c:
  test.nop:
    - require:
      - test: b
`,
	}
	out := compile(t, files, "web")
	msg := errText(out)
	if !strings.Contains(msg, "requisite cycle") {
		t.Fatalf("expected a cycle error, got:\n%s", msg)
	}
	for _, id := range []string{"a", "b", "c"} {
		if !strings.Contains(msg, id) {
			t.Errorf("the cycle should name %s: %s", id, msg)
		}
	}
	if !strings.Contains(msg, "->") {
		t.Errorf("the cycle should be printed as a path: %s", msg)
	}
}

func TestPrereqRunsBeforeItsTarget(t *testing.T) {
	// B declares prereq: A. B runs before A. SPEC section 11.5.
	files := map[string]string{
		"base|web": `
a_target:
  pkg.installed:
    - name: nginx

b_prep:
  test.nop:
    - prereq:
      - pkg: a_target
`,
	}
	out := mustCompile(t, files, "web")
	if got := runOrder(out); got[0] != "b_prep" || got[1] != "a_target" {
		t.Errorf("run order = %v; a prereq runs before its target", got)
	}
}

func TestPrereqOnUnreliableTestModeWarns(t *testing.T) {
	files := map[string]string{
		"base|web": `
runner:
  cmd.run:
    - name: /usr/bin/true

prep:
  test.nop:
    - prereq:
      - cmd: runner
`,
	}
	out := mustCompile(t, files, "web")
	warnings := out.Diags.Warnings()
	found := false
	for _, w := range warnings {
		if strings.Contains(w.Msg, "test mode is unreliable") {
			found = true
		}
	}
	if !found {
		t.Errorf("a prereq on an unreliable target must warn: %v", warnings)
	}
}

// ---- validation, SPEC section 11.2 step 10 ----

func TestUnknownStateModuleAndFunction(t *testing.T) {
	files := map[string]string{
		"base|web": "a:\n  nosuchmodule.thing: []\nb:\n  pkg.nosuchfunction: []\n",
	}
	msg := errText(compile(t, files, "web"))
	if !strings.Contains(msg, "nosuchmodule") {
		t.Errorf("an unknown module must be reported: %s", msg)
	}
	if !strings.Contains(msg, "has no function") || !strings.Contains(msg, "installed") {
		t.Errorf("an unknown function should name the ones that exist: %s", msg)
	}
}

func TestEveryErrorIsReportedTogether(t *testing.T) {
	// Salt reports the first and stops, which makes fixing a large tree an
	// iterative grind.
	files := map[string]string{
		"base|web": `
a:
  nosuchmodule.thing: []
b:
  pkg.nosuchfunction: []
c:
  file.managed:
    - name: /etc/f
    - mode: 644
d:
  test.nop:
    - require:
      - pkg: missing_target
`,
	}
	out := compile(t, files, "web")
	errs := out.Diags.Errors()
	if len(errs) < 4 {
		t.Fatalf("got %d errors, want one for each of the four problems:\n%s", len(errs), errText(out))
	}
	msg := errText(out)
	for _, want := range []string{"nosuchmodule", "nosuchfunction", "mode", "missing_target"} {
		if !strings.Contains(msg, want) {
			t.Errorf("the report is missing %q:\n%s", want, msg)
		}
	}
}

func TestUnquotedModeIsCaughtAtCompileTime(t *testing.T) {
	files := map[string]string{
		"base|web": "f:\n  file.managed:\n    - name: /etc/f\n    - mode: 0644\n",
	}
	msg := errText(compile(t, files, "web"))
	if !strings.Contains(msg, "quoted") {
		t.Errorf("an unquoted mode must be refused with advice:\n%s", msg)
	}
}

// ---- top file, SPEC section 11.2 step 1 ----

func TestHighstateResolvesTheTopFile(t *testing.T) {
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
		"base|common":    "c:\n  test.nop: []\n",
		"base|webserver": "w:\n  test.nop: []\n",
		"base|database":  "d:\n  test.nop: []\n",
	}
	out := compileWith(t, files, Config{NodeID: "web1.prod"})
	if err := out.Err(); err != nil {
		t.Fatal(err)
	}
	got := runOrder(out)
	if !equal(got, []string{"c", "w"}) {
		t.Errorf("highstate = %v, want the common and webserver states only", got)
	}
}

func TestTopFileGrainMatching(t *testing.T) {
	files := map[string]string{
		"base|top": `
base:
  'G@os_family:Debian':
    - apt_things
  'G@os_family:RedHat':
    - yum_things
`,
		"base|apt_things": "a:\n  test.nop: []\n",
		"base|yum_things": "y:\n  test.nop: []\n",
	}
	out := compileWith(t, files, Config{
		NodeID: "web1.prod",
		Grains: value.MapOf("os_family", "Debian"),
	})
	if err := out.Err(); err != nil {
		t.Fatal(err)
	}
	if got := runOrder(out); !equal(got, []string{"a"}) {
		t.Errorf("grain matching = %v", got)
	}
}

func TestTopFileMatchDirective(t *testing.T) {
	files := map[string]string{
		"base|top": `
base:
  'os_family:Debian':
    - match: grain
    - apt_things
`,
		"base|apt_things": "a:\n  test.nop: []\n",
	}
	out := compileWith(t, files, Config{NodeID: "web1.prod", Grains: value.MapOf("os_family", "Debian")})
	if err := out.Err(); err != nil {
		t.Fatal(err)
	}
	if got := runOrder(out); !equal(got, []string{"a"}) {
		t.Errorf("the match directive was not honoured: %v", got)
	}
}

func TestMissingTopFileIsReported(t *testing.T) {
	out := compileWith(t, map[string]string{}, Config{NodeID: "web1.prod"})
	if !strings.Contains(errText(out), "no top file") {
		t.Errorf("a highstate with no top file must say so:\n%s", errText(out))
	}
}

// ---- templating ----

func TestTemplatedSLSSeesGrainsAndPillar(t *testing.T) {
	files := map[string]string{
		"base|web": `
{% for pkg in pillar['packages'] %}
install_{{ pkg }}:
  pkg.installed:
    - name: {{ pkg }}
{% endfor %}

conf:
  file.managed:
    - name: /etc/{{ grains['os']|lower }}.conf
`,
	}
	out := compileWith(t, files, Config{
		NodeID: "web1.prod",
		Grains: value.MapOf("os", "Ubuntu"),
		Pillar: value.MapOf("packages", []any{"nginx", "curl"}),
	}, "web")
	if err := out.Err(); err != nil {
		t.Fatal(err)
	}
	want := []string{"install_nginx", "install_curl", "conf"}
	if got := runOrder(out); !equal(got, want) {
		t.Errorf("run order = %v, want %v", got, want)
	}
	if out.Low[2].Name != "/etc/ubuntu.conf" {
		t.Errorf("templated name = %q", out.Low[2].Name)
	}
}

func TestStateAllowAndDenyLists(t *testing.T) {
	files := map[string]string{
		"base|web": "w:\n  test.nop: []\n",
		"base|db":  "d:\n  test.nop: []\n",
	}
	out := compileWith(t, files, Config{NodeID: "n", StateDenylist: []string{"db"}}, "web", "db")
	if !strings.Contains(errText(out), "excluded by state_allowlist or state_denylist") {
		t.Errorf("the denylist should have refused db:\n%s", errText(out))
	}
}

func TestPerStateOptionsAreParsed(t *testing.T) {
	files := map[string]string{
		"base|web": `
guarded:
  cmd.run:
    - name: /usr/bin/setup
    - unless: test -f /etc/done
    - creates: /etc/done
    - retry:
        attempts: 3
        interval: 10
    - timeout: 60
    - parallel: true
    - reload_modules: true
`,
	}
	out := mustCompile(t, files, "web")
	ch := out.Low[0]
	if len(ch.Opts.Unless) != 1 {
		t.Errorf("unless = %v", ch.Opts.Unless)
	}
	if len(ch.Opts.Creates) != 1 || ch.Opts.Creates[0] != "/etc/done" {
		t.Errorf("creates = %v", ch.Opts.Creates)
	}
	if ch.Opts.Retry == nil || ch.Opts.Retry.Attempts != 3 || ch.Opts.Retry.Interval.Seconds() != 10 {
		t.Errorf("retry = %+v", ch.Opts.Retry)
	}
	if ch.Opts.Timeout.Seconds() != 60 {
		t.Errorf("timeout = %v", ch.Opts.Timeout)
	}
	if !ch.Opts.Parallel || !ch.Opts.ReloadModules {
		t.Errorf("flags = %+v", ch.Opts)
	}
	// A runner option must not reach the module as an argument.
	for _, name := range []string{"unless", "creates", "retry", "timeout", "parallel", "reload_modules"} {
		if ch.Args.Has(name) {
			t.Errorf("%s leaked into the module arguments", name)
		}
	}
}

func equal(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// Each file's rendered output reaches OnRendered, the one that failed to
// parse included: that is the file whose output an operator needs to
// see. DIVERGENCE 5.261.
func TestOnRenderedSeesEachFileIncludingTheBrokenOne(t *testing.T) {
	files := map[string]string{
		"base|web":    "include:\n  - broken\n{% set p = 'nginx' %}\nweb:\n  pkg.installed:\n    - name: {{ p }}\n",
		"base|broken": "{% for i in [1] %}\nx{{ i }}:\n  pkg.installed: []\n bad: indent\n{% endfor %}\n",
	}
	seen := map[string]string{}
	out := compileWith(t, files, Config{OnRendered: func(file, sls string, pipeline []string, text string) {
		seen[sls] = text
	}}, "web")
	if out.Err() == nil {
		t.Fatal("the broken file compiled")
	}
	if !strings.Contains(seen["web"], "- name: nginx") {
		t.Errorf("web's rendered output = %q", seen["web"])
	}
	if !strings.Contains(seen["broken"], "x1:") {
		t.Errorf("the broken file's rendered output never arrived: %q", seen["broken"])
	}
}

// A state that is its own requisite is a cycle, and Salt refuses it as
// one: 3006.28 and 3008.3, under salt-call --local, refused each form
// below as a recursive requisite (DIVERGENCE 5.461). The edge used to be
// dropped silently, so the state ran as if the requisite were not there.
func TestAStateThatRequiresItselfIsACycle(t *testing.T) {
	for name, sls := range map[string]string{
		"require":    "a:\n  test.nop:\n    - require:\n      - test: a\n",
		"watch":      "a:\n  test.nop:\n    - watch:\n      - test: a\n",
		"onchanges":  "a:\n  test.nop:\n    - onchanges:\n      - test: a\n",
		"prereq":     "a:\n  test.nop:\n    - prereq:\n      - test: a\n",
		"bare id":    "a:\n  test.nop:\n    - require:\n      - a\n",
		"require_in": "a:\n  test.nop:\n    - require_in:\n      - test: a\n",
		"own sls":    "a:\n  test.nop:\n    - require:\n      - sls: web\nb:\n  test.nop: []\n",
	} {
		msg := errText(compile(t, map[string]string{"base|web": sls}, "web"))
		if !strings.Contains(msg, "requisite cycle: a -> ") || strings.Count(msg, "requisite cycle") != 1 {
			t.Errorf("%s: want one cycle naming a, got:\n%s", name, msg)
		}
	}
	// Requiring another state in the same file is not a cycle.
	mustCompile(t, map[string]string{"base|web": "a:\n  test.nop:\n    - require:\n      - test: b\nb:\n  test.nop: []\n"}, "web")
}

// A requisite may name its target with a glob, which Salt resolves to
// every state of that module whose ID or name matches. Captured with
// salt-call --local, 3006.28 and 3008.3, 2026-10-28 (DIVERGENCE 5.467):
// `x` requiring `test: 'b*'` ran after b1 and b2 although declared before
// them, and failed when b2 did; `test: '/tmp/*'` found the state named
// /tmp/foo whose ID was `c`; `test: 'b[12]'` took b1 and b2 and not b3;
// the bare `'b*'` matched IDs. A glob matching nothing, or matching only
// states of another module, was refused (3008.3 at compile time).
func TestARequisiteGlobResolvesAsSaltDoes(t *testing.T) {
	order := func(sls string) []string {
		t.Helper()
		return runOrder(mustCompile(t, map[string]string{"base|web": sls}, "web"))
	}
	for name, tc := range map[string]struct{ sls, want string }{
		"module glob": {"x:\n  test.nop:\n    - require:\n      - test: 'b*'\nb1:\n  test.nop: []\nb2:\n  test.nop: []\n", "b1 b2 x"},
		"by name":     {"x:\n  test.nop:\n    - require:\n      - test: '/tmp/*'\nc:\n  test.nop:\n    - name: /tmp/foo\n", "c x"},
		"set":         {"x:\n  test.nop:\n    - require:\n      - test: 'b[12]'\nb1:\n  test.nop: []\nb2:\n  test.nop: []\nb3:\n  test.nop: []\n", "b1 b2 x b3"},
		"bare":        {"x:\n  test.nop:\n    - require:\n      - 'b*'\nb1:\n  test.nop: []\nb2:\n  test.nop: []\n", "b1 b2 x"},
		"onchanges":   {"x:\n  test.nop:\n    - onchanges:\n      - test: 'b*'\nb1:\n  test.nop: []\nb2:\n  test.nop: []\n", "b1 b2 x"},
	} {
		if got := strings.Join(order(tc.sls), " "); got != tc.want {
			t.Errorf("%s: ran %s, want %s", name, got, tc.want)
		}
	}
	for name, sls := range map[string]string{
		"matches nothing":  "x:\n  test.nop:\n    - require:\n      - test: 'zz*'\nb1:\n  test.nop: []\n",
		"another module":   "x:\n  test.nop:\n    - require:\n      - cmd: 'b*'\nb1:\n  test.nop: []\n",
		"bare, no matches": "x:\n  test.nop:\n    - require:\n      - 'zz*'\nb1:\n  test.nop: []\n",
	} {
		if msg := errText(compile(t, map[string]string{"base|web": sls}, "web")); msg == "" {
			t.Errorf("%s: compiled, and Salt refuses it", name)
		}
	}
	// A glob that matches the state declaring it is a self-requisite, which
	// Salt refused as recursive in the 5.461 capture (`test: '*'`).
	msg := errText(compile(t, map[string]string{"base|web": "a:\n  test.nop:\n    - require:\n      - test: '*'\nb:\n  test.nop: []\n"}, "web"))
	if !strings.Contains(msg, "requisite cycle: a -> ") {
		t.Errorf("a glob matching its own state: want a cycle, got:\n%s", msg)
	}
}

// The captured trees from the 2026-10-29 run, salt-call --local on Salt
// 3006.28 and 3008.3 (GitHub run 40812410082, a scratch branch since
// deleted). test.succeed_without_changes and test.fail_without_changes
// are written test.nop here: what is held is the order and the edges.
var saltSLSGlobTree = map[string]string{
	"base|g1":    "g1a:\n  test.nop: []\n",
	"base|g2":    "g2a:\n  test.nop: []\n",
	"base|other": "o1:\n  test.nop: []\n",
	"base|bs":    "b1:\n  test.nop: []\nb2:\n  test.nop: []\nc1:\n  test.nop: []\n",
}

func withSLS(name, src string) map[string]string {
	files := map[string]string{"base|" + name: src}
	for k, v := range saltSLSGlobTree {
		files[k] = v
	}
	return files
}

// `require: [sls: 'g*']` depends on every state of every sls the glob
// matches. Salt ran g1a, g2a, then x, and failed x with g2's failure;
// halostat refused the glob as an sls not in the run. One matching nothing
// is refused, as 3006.28 failed it; 3008.3 ran x as if the requisite
// were not there. DIVERGENCE 5.475.
func TestAnSLSRequisiteGlobResolvesAsSaltDoes(t *testing.T) {
	out := mustCompile(t, withSLS("c_slsglob",
		"x:\n  test.nop:\n    - require:\n      - sls: 'g*'\ninclude:\n  - g1\n  - g2\n"), "c_slsglob")
	if got := strings.Join(runOrder(out), " "); got != "g1a g2a x" {
		t.Errorf("ran %s; Salt ran g1a g2a x", got)
	}
	x := out.Low[len(out.Low)-1]
	if x.ID != "x" || len(x.Reqs) != 1 || len(x.Reqs[0].Resolved) != 2 {
		t.Errorf("x's requisite resolved to %+v; want g1a and g2a", x.Reqs)
	}

	msg := errText(compile(t, withSLS("c_slsglob_none",
		"x:\n  test.nop:\n    - require:\n      - sls: 'zz*'\ninclude:\n  - g1\n"), "c_slsglob_none"))
	if !strings.Contains(msg, "matches no sls") {
		t.Errorf("a glob matching no sls: want a refusal, got:\n%s", msg)
	}
}

// `require_in: [sls: g1]` makes every state of g1 require the declaring
// state. Salt ran a, then g1a (failed by a's failure), then o1. halostat
// refused an sls in an `_in` requisite. A glob, or an sls not in the
// run, is refused: Salt accepted each and attached nothing, so the
// states ran and passed although a had failed. The bare glob is refused
// as before, which Salt also accepted and dropped; the `module: glob`
// form Salt refuses too. DIVERGENCE 5.476.
func TestAnSLSInRequisiteAttachesToEveryStateOfIt(t *testing.T) {
	out := mustCompile(t, withSLS("c_in_sls",
		"a:\n  test.nop:\n    - require_in:\n      - sls: g1\ninclude:\n  - g1\n  - other\n"), "c_in_sls")
	// Salt ran a g1a o1; halostat runs o1 a g1a. The edge is the same, and
	// the difference is SPEC 11.4's ordering, not this requisite: Salt
	// runs a state's requisites just before it, walking in declaration
	// order, and halostat takes the earliest-declared state that is ready,
	// which is o1. Recorded in DIVERGENCE 5.476, not changed here.
	if got := strings.Join(runOrder(out), " "); got != "o1 a g1a" {
		t.Errorf("ran %s; want o1 a g1a (Salt: a g1a o1)", got)
	}
	for _, c := range out.Low {
		if c.ID == "g1a" && (len(c.Reqs) != 1 || c.Reqs[0].Kind != Require) {
			t.Errorf("g1a carries %+v; want a require on a", c.Reqs)
		}
		if c.ID == "o1" && len(c.Reqs) != 0 {
			t.Errorf("o1, in another sls, carries %+v", c.Reqs)
		}
	}

	for name, tc := range map[string]struct{ sls, want string }{
		"sls glob":    {"a:\n  test.nop:\n    - require_in:\n      - sls: 'g*'\ninclude:\n  - g1\n  - g2\n  - other\n", "a glob"},
		"missing sls": {"a:\n  test.nop:\n    - require_in:\n      - sls: nosuch\ninclude:\n  - bs\n", "not part of this run"},
		"bare glob":   {"a:\n  test.nop:\n    - require_in:\n      - 'b*'\ninclude:\n  - bs\n", "not declared"},
		"module glob": {"a:\n  test.nop:\n    - require_in:\n      - test: 'b*'\ninclude:\n  - bs\n", "not declared"},
		"no match":    {"a:\n  test.nop:\n    - require_in:\n      - test: 'zz*'\ninclude:\n  - bs\n", "not declared"},
	} {
		msg := errText(compile(t, withSLS("c_in", tc.sls), "c_in"))
		if !strings.Contains(msg, tc.want) {
			t.Errorf("%s: want a refusal saying %q, got:\n%s", name, tc.want, msg)
		}
	}
}

// use copies arguments and orders nothing. Salt ran `u1a`, which a
// `use_in` made use `a`, before `a` (captured, 3006.28 and 3008.3);
// halostat ordered it after, as if use were require. A state using itself
// is not a cycle. DIVERGENCE 5.478.
func TestUseConstrainsNoOrder(t *testing.T) {
	files := withSLS("i_use", "a:\n  test.nop:\n    - use_in:\n      - sls: u1\ninclude:\n  - u1\n  - other\n")
	files["base|u1"] = "u1a:\n  test.nop: []\n"
	out := mustCompile(t, files, "i_use")
	if got := strings.Join(runOrder(out), " "); got != "u1a o1 a" {
		t.Errorf("ran %s; Salt ran u1a o1 a", got)
	}
	for _, src := range []string{
		"a:\n  test.nop:\n    - use:\n      - test: a\nb:\n  test.nop: []\n",
		"a:\n  test.nop:\n    - use_in:\n      - test: a\nb:\n  test.nop: []\n",
	} {
		if msg := errText(compile(t, map[string]string{"base|s": src}, "s")); msg != "" {
			t.Errorf("a state using itself was refused:\n%s", msg)
		}
	}
}

// listen takes no sls. Salt reads `sls: g1` as a state of module `sls`
// and fails the run, "Referenced state sls: g1 does not exist"; captured
// for listen_in, read from salt/state.py for listen, whose lookup is the
// same. halostat attached a reaction to every state of g1. DIVERGENCE 5.478.
func TestListenNamingAnSLSIsRefused(t *testing.T) {
	for _, src := range []string{
		"a:\n  test.nop:\n    - listen_in:\n      - sls: g1\ninclude:\n  - g1\n",
		"a:\n  test.nop:\n    - listen:\n      - sls: g1\ninclude:\n  - g1\n",
	} {
		msg := errText(compile(t, withSLS("l", src), "l"))
		if !strings.Contains(msg, `Referenced state sls: g1 does not exist`) {
			t.Errorf("not refused as Salt fails it:\n%s\n%s", src, msg)
		}
	}
}

// Salt has no `_any_in` and no `onfail_all_in`; it passes the keyword to
// the function and attaches nothing. halostat read the four `_any_in`
// forms as requisites. DIVERGENCE 5.478.
func TestAnyInRequisitesAreRefused(t *testing.T) {
	for _, kw := range []string{"require_any_in", "watch_any_in", "onchanges_any_in", "onfail_any_in", "onfail_all_in"} {
		src := "a:\n  test.nop:\n    - " + kw + ":\n      - sls: g1\ninclude:\n  - g1\n"
		msg := errText(compile(t, withSLS("n", src), "n"))
		if !strings.Contains(msg, "Salt has no "+kw) {
			t.Errorf("%s not refused:\n%s", kw, msg)
		}
	}
}
