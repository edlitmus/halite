//go:build unix

package keystore

import (
	"os"
	"path/filepath"
	"testing"
)

// Root opening the store's lock gives it to the directory's owner, who could
// have put a link at its name: a symbolic link or a hard link to
// /etc/shadow, which a chown by name handed to them (finding 82 of the
// 2026-12-10 audit). Either is refused, and nothing is handed on; a plain
// lock is still given to the owner, through the open file.
func TestRootRefusesALockThatIsALinkTheStoresOwnerPlanted(t *testing.T) {
	l := fakeRoot(t)
	for _, plant := range []struct {
		name string
		link func(victim, lock string) error
	}{
		{"symbolic link", os.Symlink},
		{"hard link", os.Link},
	} {
		t.Run(plant.name, func(t *testing.T) {
			clear(l.calls)
			dir := t.TempDir()
			victim := filepath.Join(dir, "shadow")
			if err := os.WriteFile(victim, []byte("root:x\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			keys := filepath.Join(dir, "keys")
			s, err := Open(keys)
			if err != nil {
				t.Fatal(err)
			}
			if err := plant.link(victim, filepath.Join(keys, lockName)); err != nil {
				t.Fatal(err)
			}
			if _, err := s.tryLocked(); err == nil {
				t.Errorf("a lock that is a %s to another file was taken", plant.name)
			}
			for p := range l.calls {
				if filepath.Base(p) == lockName || p == victim {
					t.Errorf("%s was handed on through a planted %s", p, plant.name)
				}
			}
		})
	}
	t.Run("plain lock", func(t *testing.T) {
		clear(l.calls)
		keys := filepath.Join(t.TempDir(), "keys")
		s, err := Open(keys)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.tryLocked(); err != nil {
			t.Fatal(err)
		}
		if _, ok := l.calls[filepath.Join(keys, lockName)]; !ok {
			t.Errorf("the lock was not handed to the store's owner: %v", l.calls)
		}
	})
}
