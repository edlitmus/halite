//go:build freebsd

package builtin

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/edlitmus/halite/internal/exec"
)

// These run the real syscalls and the real getfacl and setfacl, as
// whoever runs the suite: a file's owner may set its ACL, so no root is
// needed. They need the temporary directory on a filesystem with NFSv4
// ACLs -- ZFS, as on beastie -- and skip naming that where it is not; a
// UFS /tmp, as a stock FreeBSD VM has, keeps POSIX.1e ACLs, which the
// descriptor path does not handle yet (#1215).

func nfsv4TempTree(t *testing.T) (dir string, tree *os.Root) {
	t.Helper()
	dir = t.TempDir()
	tree, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tree.Close() })
	f, err := aclOpenInTree(tree, ".")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, isNFSv4, err := aclReadNFSv4FD(f); err != nil || !isNFSv4 {
		t.Skipf("%s does not keep NFSv4 ACLs (err %v); these need ZFS or a UFS mounted with nfsv4acls", dir, err)
	}
	return dir, tree
}

func getfaclEntries(t *testing.T, path string) []aclEntry {
	t.Helper()
	_, _, entries, err := readACL(&exec.Context{Ctx: context.Background(), Runner: &exec.OSRunner{}}, path, false)
	if err != nil {
		t.Fatal(err)
	}
	return entries
}

// The point of the descriptor: once a recursive state has opened a path,
// what an account does to the name -- the file swapped for a link, or a
// directory on the way swapped for one -- does not move the ACL. The
// change lands on the file that was opened, and the link's target keeps
// its ACL (finding 66).
func TestASwapAfterTheOpenCannotMoveTheACLToTheLinksTarget(t *testing.T) {
	for _, tc := range []struct {
		name string
		swap func(dir, victim string) (opened string)
	}{
		{"file swapped for a link", func(dir, victim string) string {
			name := filepath.Join(dir, "sub", "g")
			if err := os.Rename(name, name+".opened"); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(victim, name); err != nil {
				t.Fatal(err)
			}
			return name + ".opened"
		}},
		{"directory on the way swapped for a link", func(dir, victim string) string {
			sub := filepath.Join(dir, "sub")
			if err := os.Rename(sub, sub+".opened"); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Dir(victim), sub); err != nil {
				t.Fatal(err)
			}
			return filepath.Join(sub+".opened", "g")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, tree := nfsv4TempTree(t)
			if err := os.Mkdir(filepath.Join(dir, "sub"), 0o755); err != nil {
				t.Fatal(err)
			}
			writeFile(t, filepath.Join(dir, "sub", "g"), "")
			victim := filepath.Join(t.TempDir(), "g")
			writeFile(t, victim, "")
			victimBefore := getfaclEntries(t, victim)

			f, err := aclOpenInTree(tree, filepath.Join("sub", "g"))
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			opened := tc.swap(dir, victim)
			entries, _, err := aclReadNFSv4FD(f)
			if err != nil {
				t.Fatal(err)
			}
			plan, err := planNFSv4Set("g", entries, "user", "nobody", "rwx", "", "allow")
			if err != nil {
				t.Fatal(err)
			}
			if err := aclWriteNFSv4FD(f, plan.next); err != nil {
				t.Fatal(err)
			}

			if got := getfaclEntries(t, victim); !reflect.DeepEqual(got, victimBefore) {
				t.Errorf("the link's target's ACL changed:\n%+v\nwas\n%+v", got, victimBefore)
			}
			if findACLEntry(getfaclEntries(t, opened), "user", "nobody", "allow") == nil {
				t.Errorf("the opened file %s did not get the entry", opened)
			}
		})
	}
}

// The descriptor path decides with the same plans as acl.set and
// acl.remove but writes the whole ACL itself, where they hand setfacl one
// entry. The two are held to the same ACL by running one sequence both
// ways, on two files, and reading both back with getfacl.
func TestTheDescriptorPathLeavesTheACLSetfaclWould(t *testing.T) {
	dir, tree := nfsv4TempTree(t)
	viaTool, viaFD := filepath.Join(dir, "tool"), filepath.Join(dir, "fd")
	writeFile(t, viaTool, "")
	writeFile(t, viaFD, "")

	steps := []struct {
		remove                bool
		tag, qualifier, perms string
	}{
		{false, "user", "nobody", "rwx"},
		{false, "group", "wheel", "rR"},
		{false, "group", "operator", "read_set"},
		{false, "user", "nobody", "r"}, // an entry already there changes in place
		{true, "group", "wheel", ""},
		{false, "everyone@", "", "rwxpaARWcs"},
		{true, "user", "nobody", ""},
		{false, "user", "nobody", "w"}, // and comes back at the front
	}
	c := &exec.Context{Ctx: context.Background(), Runner: &exec.OSRunner{}}
	for i, step := range steps {
		args := aclArgs("name", viaTool, "tag", step.tag, "qualifier", step.qualifier)
		var toolErr error
		if step.remove {
			_, toolErr = aclRemoveFn(c, args)
		} else {
			args.Set("perms", step.perms)
			_, toolErr = aclSetFn(c, args)
		}
		if toolErr != nil {
			t.Fatalf("step %d through setfacl: %v", i, toolErr)
		}

		f, err := aclOpenInTree(tree, "fd")
		if err != nil {
			t.Fatal(err)
		}
		entries, _, err := aclReadNFSv4FD(f)
		if err != nil {
			t.Fatal(err)
		}
		var plan aclNFSv4Plan
		if step.remove {
			plan, _, err = planNFSv4Remove(viaFD, entries, step.tag, step.qualifier, "")
		} else {
			plan, err = planNFSv4Set(viaFD, entries, step.tag, step.qualifier, step.perms, "", "allow")
		}
		if err == nil && plan.changed {
			err = aclWriteNFSv4FD(f, plan.next)
		}
		f.Close()
		if err != nil {
			t.Fatalf("step %d through the descriptor: %v", i, err)
		}

		if tool, fd := getfaclEntries(t, viaTool), getfaclEntries(t, viaFD); !reflect.DeepEqual(tool, fd) {
			t.Fatalf("after step %d setfacl left\n%+v\nand the descriptor\n%+v", i, tool, fd)
		}
	}
}

// Every column of both fields, set by setfacl and read back through the
// descriptor, reads as getfacl reads it: the bit tables are checked
// against the tool letter by letter, not only for the letters one
// capture happened to hold.
func TestEveryPermissionAndFlagLetterReadsThroughTheDescriptorAsGetfaclPrintsIt(t *testing.T) {
	dir, tree := nfsv4TempTree(t)
	name := filepath.Join(dir, "d")
	if err := os.Mkdir(name, 0o755); err != nil {
		t.Fatal(err)
	}
	c := &exec.Context{Ctx: context.Background(), Runner: &exec.OSRunner{}}
	for i, letter := range nfsv4PermLetters {
		qualifier := []string{"nobody", "root", "daemon", "operator", "bin", "tty", "kmem", "games", "news", "man", "sshd", "smmsp", "mailnull", "bind"}[i]
		flags := ""
		if i < len(nfsv4FlagLetters) && nfsv4FlagLetters[i] != 0 {
			flags = string(nfsv4FlagLetters[i])
			if flags == "i" || flags == "n" {
				flags += "f" // FreeBSD refuses inherit_only and no_propagate without an inherit flag
			}
		}
		if _, err := aclSetFn(c, aclArgs("name", name, "tag", "user", "qualifier", qualifier,
			"perms", string(letter), "flags", flags)); err != nil {
			t.Fatalf("setting %c with flags %q: %v", letter, flags, err)
		}
	}
	f, err := aclOpenInTree(tree, "d")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	got, _, err := aclReadNFSv4FD(f)
	if err != nil {
		t.Fatal(err)
	}
	if want := getfaclEntries(t, name); !reflect.DeepEqual(got, want) {
		t.Fatalf("through the descriptor\n%+v\ngetfacl\n%+v", got, want)
	}
}
