//go:build freebsd

package builtin

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/edlitmus/halite/internal/exec"
	"github.com/edlitmus/halite/internal/value"
)

// These run the real syscalls and the real getfacl and setfacl, as
// whoever runs the suite: a file's owner may set its ACL, so no root is
// needed. Each needs a directory on a filesystem of its family, and
// skips naming that where there is none. NFSv4 uses the temporary
// directory, which is ZFS on beastie. POSIX.1e uses $HALITE_TEST_UFS_DIR
// when it is set, and the temporary directory otherwise -- which is UFS
// on the lab's freebsd15ufs row, but keeps POSIX.1e ACLs only when
// mounted with `acls`.

func aclFamilyTempTree(t *testing.T, family string) (dir string, tree *os.Root) {
	t.Helper()
	base := ""
	if family == aclFamilyPOSIX {
		base = os.Getenv("HALITE_TEST_UFS_DIR")
	}
	if base == "" {
		dir = t.TempDir()
	} else {
		var err error
		if dir, err = os.MkdirTemp(base, "acl"); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.RemoveAll(dir) })
	}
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
	if got, err := aclFamilyFD(f); err != nil || got != family {
		t.Skipf("%s keeps %q ACLs, not %s (err %v): NFSv4 needs ZFS or UFS mounted with nfsv4acls, "+
			"POSIX.1e a UFS mounted with acls, named by HALITE_TEST_UFS_DIR", dir, got, family, err)
	}
	return dir, tree
}

func nfsv4TempTree(t *testing.T) (string, *os.Root) { return aclFamilyTempTree(t, aclFamilyNFSv4) }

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
// its ACL (finding 66). Run for each family, through the same function
// the state calls once the file is open.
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
		for _, family := range []string{aclFamilyNFSv4, aclFamilyPOSIX} {
			t.Run(family+"/"+tc.name, func(t *testing.T) {
				dir, tree := aclFamilyTempTree(t, family)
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
				c := &exec.Context{Ctx: context.Background(), Runner: &exec.OSRunner{}}
				req := aclStateRequest{names: []string{"nobody"}, tag: "user", perms: "rwx"}
				apply, typ := aclStateApplyNFSv4FD, "allow"
				if family == aclFamilyPOSIX {
					apply, typ = aclStateApplyPOSIXFD, ""
				}
				if err := apply(c, f, "g", req, value.NewMap(0)); err != nil {
					t.Fatal(err)
				}

				if got := getfaclEntries(t, victim); !reflect.DeepEqual(got, victimBefore) {
					t.Errorf("the link's target's ACL changed:\n%+v\nwas\n%+v", got, victimBefore)
				}
				if findACLEntry(getfaclEntries(t, opened), "user", "nobody", typ) == nil {
					t.Errorf("the opened file %s did not get the entry", opened)
				}
			})
		}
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
		var plan aclPlan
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

// The POSIX.1e half of the agreement: setfacl recalculates the mask after
// every -m and -x and seeds an empty default ACL, and the descriptor
// path has to do both itself (planPOSIXSet, planPOSIXRemove). One
// sequence runs both ways -- through acl.set and acl.remove, and through
// the function the state calls -- on the access ACL of two files and the
// default ACL of two directories, and getfacl reads both after each step.
func TestThePOSIXDescriptorPathLeavesTheACLSetfaclWould(t *testing.T) {
	dir, tree := aclFamilyTempTree(t, aclFamilyPOSIX)
	type step struct {
		remove                bool
		tag, qualifier, perms string
	}
	for _, tc := range []struct {
		name      string
		isDefault bool
		steps     []step
	}{
		{"access", false, []step{
			{false, "user", "nobody", "rwx"},
			{false, "group", "operator", "r"},
			{false, "user", "nobody", "r"}, // in place; the mask follows
			{false, "mask", "", "rw"},      // named: no recalculation
			{false, "user", "", "rw"},
			{false, "group", "", "rwx"},
			{false, "group", "", "r"},
			{false, "user", "nobody", "rwx"},
			{true, "user", "nobody", ""},    // the mask narrows from rwx to r--
			{true, "group", "operator", ""}, // no named entry left; the mask stays
		}},
		{"default", true, []step{
			{false, "user", "nobody", "rx"}, // seeded from the access ACL
			{false, "group", "wheel", "w"},
			{false, "other", "", "r"},
			{true, "user", "nobody", ""},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			viaTool, viaFD := filepath.Join(dir, tc.name+"-tool"), filepath.Join(dir, tc.name+"-fd")
			for _, p := range []string{viaTool, viaFD} {
				if tc.isDefault {
					if err := os.Mkdir(p, 0o755); err != nil {
						t.Fatal(err)
					}
				} else {
					writeFile(t, p, "")
				}
			}
			c := &exec.Context{Ctx: context.Background(), Runner: &exec.OSRunner{}}
			read := func(p string) []aclEntry {
				if !tc.isDefault {
					return getfaclEntries(t, p)
				}
				entries, err := readDefaultACL(c, p)
				if err != nil {
					t.Fatal(err)
				}
				return entries
			}
			for i, s := range tc.steps {
				args := aclArgs("name", viaTool, "tag", s.tag, "qualifier", s.qualifier, "default", tc.isDefault)
				var err error
				if s.remove {
					_, err = aclRemoveFn(c, args)
				} else {
					args.Set("perms", s.perms)
					_, err = aclSetFn(c, args)
				}
				if err != nil {
					t.Fatalf("step %d through setfacl: %v", i, err)
				}

				f, err := aclOpenInTree(tree, filepath.Base(viaFD))
				if err != nil {
					t.Fatal(err)
				}
				req := aclStateRequest{names: []string{s.qualifier}, tag: s.tag, perms: s.perms, isDefault: tc.isDefault, remove: s.remove}
				err = aclStateApplyPOSIXFD(c, f, viaFD, req, value.NewMap(0))
				f.Close()
				if err != nil {
					t.Fatalf("step %d through the descriptor: %v", i, err)
				}

				if tool, fd := read(viaTool), read(viaFD); !reflect.DeepEqual(tool, fd) {
					t.Fatalf("after step %d setfacl left\n%+v\nand the descriptor\n%+v", i, tool, fd)
				}
			}
		})
	}
}

// A recursive state on either family's tree goes through descriptors:
// it runs no command at all -- the recorder would hold any getfacl or
// setfacl -- and every path ends with the entry, read back by the real
// getfacl. Without this, a state that quietly took the name branch would
// pass everything above, which call the descriptor functions directly.
func TestARecursiveStateRunsNoToolOnEitherFamilysTree(t *testing.T) {
	for _, tc := range []struct {
		family, acltype, typ string
		isDefault            bool
	}{
		{aclFamilyNFSv4, "user", "allow", false},
		{aclFamilyPOSIX, "user", "", false},
		{aclFamilyPOSIX, "default:user", "", true},
	} {
		t.Run(tc.family+"/"+tc.acltype, func(t *testing.T) {
			dir, _ := aclFamilyTempTree(t, tc.family)
			if err := os.MkdirAll(filepath.Join(dir, "sub", "deeper"), 0o755); err != nil {
				t.Fatal(err)
			}
			writeFile(t, filepath.Join(dir, "sub", "g"), "")
			c := aclContext(nil)
			res := aclStateCall(t, c, "acl.present",
				aclArgs("name", dir, "acl_type", tc.acltype, "acl_name", "nobody", "perms", "rx", "recurse", true))
			if !res.Succeeded() {
				t.Fatalf("the state failed: %s", res.Comment)
			}
			if ran := c.Runner.(*exec.RecordingRunner).RanCommands(); len(ran) > 0 {
				t.Fatalf("the state ran %q; on this tree it should go through descriptors", ran)
			}
			paths := []string{dir, filepath.Join(dir, "sub"), filepath.Join(dir, "sub", "deeper")}
			if !tc.isDefault {
				paths = append(paths, filepath.Join(dir, "sub", "g"))
			}
			real := &exec.Context{Ctx: context.Background(), Runner: &exec.OSRunner{}}
			for _, p := range paths {
				entries := getfaclEntries(t, p)
				if tc.isDefault {
					var err error
					if entries, err = readDefaultACL(real, p); err != nil {
						t.Fatal(err)
					}
				}
				if findACLEntry(entries, "user", "nobody", tc.typ) == nil {
					t.Errorf("%s has no entry for nobody: %+v", p, entries)
				}
			}
		})
	}
}
