//go:build freebsd || linux

package builtin

import (
	"context"
	"os"
	osexec "os/exec"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/halostat/halostat/internal/exec"
	"github.com/halostat/halostat/internal/value"
)

// These run the real syscalls and the real getfacl and setfacl, as
// whoever runs the suite: a file's owner may set its ACL, so no root is
// needed. Each needs a directory on a filesystem of its family, and
// skips naming that where there is none. NFSv4 uses the temporary
// directory, which is ZFS on beastie. POSIX.1e uses $HALOSTAT_TEST_UFS_DIR
// when it is set, and the temporary directory otherwise -- which is UFS
// on the lab's freebsd15ufs row, but keeps POSIX.1e ACLs only when
// mounted with `acls`. On Linux the temporary directory is usually ext4
// or tmpfs, both of which keep them, and the tests need the `acl`
// package's getfacl and setfacl, which a minimal image may lack.
//
// The entries read back follow links (readACL's followSymlink): every
// path read is a regular file or a directory, and Linux's getfacl has
// no flag that does otherwise.

func aclFamilyTempTree(t *testing.T, family string) (dir string, tree *os.Root) {
	t.Helper()
	for _, tool := range []string{"getfacl", "setfacl"} {
		if _, err := osexec.LookPath(tool); err != nil {
			t.Skipf("this host has no %s to compare the descriptor path against", tool)
		}
	}
	base := ""
	if family == aclFamilyPOSIX {
		base = os.Getenv("HALOSTAT_TEST_UFS_DIR")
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
	if got := aclFamilyByTool(t, dir); got != family {
		t.Skipf("%s keeps %q ACLs, not %s: NFSv4 needs FreeBSD with ZFS or UFS mounted with nfsv4acls, "+
			"POSIX.1e a UFS mounted with acls, named by HALOSTAT_TEST_UFS_DIR, or on Linux a filesystem with ACLs", dir, got, family)
	}
	return dir, tree
}

// aclFamilyByTool names the ACL family dir keeps by asking getfacl and
// setfacl, and not aclFamilyFD: these tests decide whether to run with
// it, so asking the code under test let a build whose aclFamilyFD never
// answered skip every test that should have caught it (a deliberate
// break did exactly that). getfacl prints a POSIX.1e ACL from the mode
// on a filesystem that keeps none, so a POSIX.1e answer is confirmed by
// setfacl writing a mask entry, which such a filesystem refuses.
func aclFamilyByTool(t *testing.T, dir string) string {
	t.Helper()
	probe := filepath.Join(dir, ".family-probe")
	writeFile(t, probe, "")
	defer os.Remove(probe)
	family := aclFamilyOf(getfaclEntries(t, probe))
	if family == aclFamilyPOSIX {
		if err := osexec.Command("setfacl", "-m", "m::rwx", probe).Run(); err != nil {
			return ""
		}
	}
	return family
}

func nfsv4TempTree(t *testing.T) (string, *os.Root) { return aclFamilyTempTree(t, aclFamilyNFSv4) }

func getfaclEntries(t *testing.T, path string) []aclEntry {
	t.Helper()
	_, _, entries, err := readACL(&exec.Context{Ctx: context.Background(), Runner: &exec.OSRunner{}}, path, true)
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

// The name is resolved once, by the O_PATH open; the reopen that gives a
// descriptor the ACL calls accept goes through that descriptor -- O_EMPTY_PATH
// on FreeBSD, /proc/self/fd on Linux -- and not through the name again. A
// swap of the name for a link between the two must not move the ACL. The
// swap above comes after the reopen and cannot see this: a reopen by name
// passed it (a deliberate break on Linux).
func TestASwapBetweenTheOpenAndTheReopenCannotMoveTheACL(t *testing.T) {
	for _, family := range []string{aclFamilyNFSv4, aclFamilyPOSIX} {
		t.Run(family, func(t *testing.T) {
			dir, tree := aclFamilyTempTree(t, family)
			name := filepath.Join(dir, "g")
			writeFile(t, name, "")
			victim := filepath.Join(t.TempDir(), "victim")
			writeFile(t, victim, "")
			victimBefore := getfaclEntries(t, victim)
			swapped := false
			aclBeforeReopen = func() {
				if err := os.Rename(name, name+".opened"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(victim, name); err != nil {
					t.Fatal(err)
				}
				swapped = true
			}
			t.Cleanup(func() { aclBeforeReopen = func() {} })

			f, err := aclOpenInTree(tree, "g")
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			if !swapped {
				t.Fatal("the swap never ran, so this proves nothing")
			}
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
			if findACLEntry(getfaclEntries(t, name+".opened"), "user", "nobody", typ) == nil {
				t.Errorf("the opened file did not get the entry")
			}
		})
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
			{false, "group", "nogroup", "w"},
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
