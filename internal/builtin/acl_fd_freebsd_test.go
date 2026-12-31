//go:build freebsd

package builtin

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/halostat/halostat/internal/exec"
)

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
