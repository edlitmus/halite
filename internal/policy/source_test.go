package policy

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/yaml"
)

const reloadGrants = `
roles:
  ops:
    - target: '*'
      functions: ['test.ping']
bindings:
  - principal: 'local:ed'
    roles: ['ops']
`

const reloadGrantsNothing = `
roles:
  ops:
    - target: '*'
      functions: ['test.ping']
bindings: []
`

// reloadLab is a policy file and a Source over it with a clock the test
// moves.
type reloadLab struct {
	path   string
	mu     sync.Mutex
	now    time.Time
	source *Source
	reads  int
}

func newReloadLab(t *testing.T, body string) *reloadLab {
	t.Helper()
	l := &reloadLab{path: filepath.Join(t.TempDir(), "policy.yaml"), now: time.Unix(1_800_000_000, 0)}
	l.write(t, body)
	source, err := OpenSource(l.path, SourceOptions{
		Now:     l.clock,
		Settle:  time.Second,
		Prepare: func(*Policy) { l.reads++ },
	})
	if err != nil {
		t.Fatal(err)
	}
	l.source = source
	return l
}

func (l *reloadLab) clock() time.Time { l.mu.Lock(); defer l.mu.Unlock(); return l.now }

func (l *reloadLab) advance(d time.Duration) { l.mu.Lock(); l.now = l.now.Add(d); l.mu.Unlock() }

// write puts body at the path in place, as an editor that does not
// rename does, and moves the file's time on so a same-size write is seen.
func (l *reloadLab) write(t *testing.T, body string) {
	t.Helper()
	if err := os.WriteFile(l.path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	stamp := time.Unix(1_800_000_000, 0).Add(time.Duration(len(body)) * time.Second).Add(time.Duration(l.reads+1) * time.Hour)
	if err := os.Chtimes(l.path, stamp, stamp); err != nil {
		t.Fatal(err)
	}
}

func (l *reloadLab) roles(t *testing.T) []string {
	t.Helper()
	p, err := l.source.Current()
	if err != nil {
		t.Fatalf("the policy does not load: %v", err)
	}
	return p.RolesFor("local:ed")
}

// An edit reaches Current once it has held for the settle time, and not
// before; the policy adopted before it is the answer meanwhile.
func TestAnEditedPolicyIsAdoptedOnceItSettles(t *testing.T) {
	l := newReloadLab(t, reloadGrants)
	if got := l.roles(t); len(got) != 1 || got[0] != "ops" {
		t.Fatalf("at start local:ed has %v, want [ops]", got)
	}
	l.write(t, reloadGrantsNothing)
	if got := l.roles(t); len(got) != 1 {
		t.Errorf("an edit was adopted before it settled: %v", got)
	}
	l.advance(999 * time.Millisecond)
	if got := l.roles(t); len(got) != 1 {
		t.Errorf("an edit was adopted %v after it was seen, inside the settle time: %v", 999*time.Millisecond, got)
	}
	l.advance(time.Millisecond)
	if got := l.roles(t); len(got) != 0 {
		t.Errorf("the edit removing the binding was not adopted once settled: %v", got)
	}
	if l.reads != 2 {
		t.Errorf("Prepare ran %d times, want 2: once at start and once for the edit", l.reads)
	}
	if got := l.roles(t); len(got) != 0 || l.reads != 2 {
		t.Errorf("an unchanged file was read again: %d reads", l.reads)
	}
}

// A file caught part-way through being written is not adopted: a policy
// cut inside a deny list grants what the whole file refuses. The write
// that finishes it inside the settle time starts the wait again.
func TestAPolicyCaughtMidWriteIsNotAdopted(t *testing.T) {
	whole := `
roles:
  ops:
    - target: '*'
      functions: ['state.apply']
      args:
        'state.apply':
          deny_sls: ['secrets', 'secrets.*']
bindings:
  - principal: 'local:ed'
    roles: ['ops']
`
	l := newReloadLab(t, reloadGrants)
	cut := whole[:strings.Index(whole, ", 'secrets.*'")] + "]\n" + whole[strings.Index(whole, "bindings:"):]
	l.write(t, cut)
	l.advance(500 * time.Millisecond)
	_, _ = l.source.Current()
	l.write(t, whole)
	l.advance(600 * time.Millisecond)
	p, err := l.source.Current()
	if err != nil {
		t.Fatal(err)
	}
	if got := p.Roles["ops"][0].Functions; len(got) != 1 || got[0] != "test.ping" {
		t.Errorf("a file still being written was adopted: %+v", p.Roles["ops"])
	}
	l.advance(time.Second)
	p, err = l.source.Current()
	if err != nil {
		t.Fatal(err)
	}
	if got := p.Roles["ops"][0].Args["state.apply"].DenySLS; len(got) != 2 {
		t.Errorf("the finished file's deny_sls is %v, want both entries", got)
	}
}

// A settled file that does not load is an error, not the last good copy,
// and a file taken away is a nil policy; both take effect, and the fix
// is adopted.
func TestABrokenOrMissingPolicyGrantsNothing(t *testing.T) {
	l := newReloadLab(t, reloadGrants)
	var told []error
	l.source.report = func(_ []yaml.Warning, err error) { told = append(told, err) }

	l.write(t, "roles: [this is not a mapping\n")
	_, _ = l.source.Current() // seen now; it settles a second from here
	l.advance(time.Second)
	if p, err := l.source.Current(); err == nil || p != nil {
		t.Errorf("a settled file that does not parse answered %v, %v; want no policy and an error", p, err)
	}
	if len(told) != 1 || told[0] == nil {
		t.Errorf("the failure was reported as %v, want one error", told)
	}

	l.write(t, reloadGrants)
	_, _ = l.source.Current()
	l.advance(time.Second)
	if got := l.roles(t); len(got) != 1 {
		t.Errorf("the fixed file was not adopted: %v", got)
	}

	if err := os.Remove(l.path); err != nil {
		t.Fatal(err)
	}
	if p, err := l.source.Current(); p != nil || err != nil {
		t.Errorf("with the file removed: %v, %v; want no policy and no error", p, err)
	}
}

// OpenSource refuses a file that does not load, as start did.
func TestOpenSourceRefusesABadPolicy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(path, []byte("roles: [no\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenSource(path, SourceOptions{}); err == nil {
		t.Error("a policy that does not load opened")
	}
}
