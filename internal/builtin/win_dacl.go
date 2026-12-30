package builtin

import (
	"fmt"
	"os"
	"strings"

	"github.com/halostat/halostat/internal/exec"
	"github.com/halostat/halostat/internal/signature"
	"github.com/halostat/halostat/internal/states"
	"github.com/halostat/halostat/internal/value"
)

// win_dacl, SPEC sections 15.3 and 15.5.
//
// Windows has no uid and gid, so `file`'s `user:` attribute and every
// state that sets ownership went through a refusal on this platform:
// the access control list is where the answer lives, and nothing read or
// wrote one. This is the module SPEC names for it, and wiring it in is
// what makes `file.managed` with a `win_perms:` block do something.
//
// The permission levels and the applies-to names are Salt's, because a
// tree being migrated already writes `perms: full_control` and
// `applies_to: this_folder_subfolders_files`. Renaming them would make
// the module correct and useless.
//
// The registration is here rather than in the platform file so that
// `sys.list_functions` names these on every platform and the signature's
// own Platforms field produces the refusal. A module that is absent off
// its platform makes "not written yet" and "you have mistyped it" the
// same message.

// winOnly is the platform restriction every function here carries.
var winOnly = []string{"windows"}

func registerWinDACL(r *Registries) {
	pathParam := nameParam("The file or directory. Defaults to the state ID.")

	r.Exec.Add(
		exec.Module{
			Sig: signature.Signature{
				Module: "win_dacl", Function: "get_owner",
				Doc:       "Return the account that owns a path.",
				Params:    []signature.Param{req("path", signature.String, "The file or directory.")},
				Returns:   "the account, as DOMAIN\\name",
				TestMode:  signature.TestNotApplicable,
				Platforms: winOnly,
				Section:   "15.3",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) {
				return winDACLGetOwner(states.Str(args, "path", ""))
			},
		},
		exec.Module{
			Sig: signature.Signature{
				Module: "win_dacl", Function: "set_owner",
				Doc: "Make an account the owner of a path.",
				Params: []signature.Param{
					req("path", signature.String, "The file or directory."),
					req("owner", signature.String, "The account to make the owner."),
				},
				Mutates:    true,
				TestMode:   signature.TestReliable,
				Privileges: []string{"root"},
				Platforms:  winOnly,
				Section:    "15.3",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) {
				path := states.Str(args, "path", "")
				owner := states.Str(args, "owner", "")
				if c.Test {
					return true, nil
				}
				if err := winDACLSetOwner(path, owner); err != nil {
					return nil, err
				}
				return true, nil
			},
		},
		exec.Module{
			Sig: signature.Signature{
				Module: "win_dacl", Function: "get_permissions",
				Doc: "Return a path's access control list, in the order Windows evaluates it.",
				Params: []signature.Param{
					req("path", signature.String, "The file or directory."),
				},
				Returns:   "a list of entries, each with trustee, kind, permission, applies_to, and inherited",
				TestMode:  signature.TestNotApplicable,
				Platforms: winOnly,
				Section:   "15.3",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) {
				return winDACLEntries(states.Str(args, "path", ""))
			},
		},
		exec.Module{
			Sig: signature.Signature{
				Module: "win_dacl", Function: "has_permission",
				Doc: "Report whether a trustee is granted at least a permission on a path.",
				Params: []signature.Param{
					req("path", signature.String, "The file or directory."),
					req("trustee", signature.String, "The account."),
					opt("permission", signature.String, "full_control", "The level to test for."),
					opt("exact", signature.Bool, false,
						"Require the entry to be exactly this level rather than at least it."),
				},
				Returns:   "true when the trustee has it",
				TestMode:  signature.TestNotApplicable,
				Platforms: winOnly,
				Section:   "15.3",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) {
				return winDACLHasPermission(
					states.Str(args, "path", ""),
					states.Str(args, "trustee", ""),
					states.Str(args, "permission", "full_control"),
					states.Bool(args, "exact", false))
			},
		},
		exec.Module{
			Sig: signature.Signature{
				Module: "win_dacl", Function: "grant",
				Doc: "Give a trustee a permission on a path, replacing what it had.",
				Params: []signature.Param{
					req("path", signature.String, "The file or directory."),
					req("trustee", signature.String, "The account."),
					opt("permission", signature.String, "read", "The level to grant."),
					opt("applies_to", signature.String, "this_folder_subfolders_files",
						"What the entry covers, for a directory."),
					opt("deny", signature.Bool, false, "Write a deny entry rather than an allow."),
				},
				Mutates:    true,
				TestMode:   signature.TestReliable,
				Privileges: []string{"root"},
				Platforms:  winOnly,
				Section:    "15.3",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) {
				if c.Test {
					return true, nil
				}
				err := winDACLGrant(
					states.Str(args, "path", ""),
					states.Str(args, "trustee", ""),
					states.Str(args, "permission", "read"),
					states.Str(args, "applies_to", "this_folder_subfolders_files"),
					states.Bool(args, "deny", false))
				if err != nil {
					return nil, err
				}
				return true, nil
			},
		},
		exec.Module{
			Sig: signature.Signature{
				Module: "win_dacl", Function: "revoke",
				Doc: "Remove every entry a trustee has of its own on a path.",
				Params: []signature.Param{
					req("path", signature.String, "The file or directory."),
					req("trustee", signature.String, "The account."),
				},
				Mutates:    true,
				TestMode:   signature.TestReliable,
				Privileges: []string{"root"},
				Platforms:  winOnly,
				Section:    "15.3",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) {
				if c.Test {
					return true, nil
				}
				if err := winDACLRevoke(states.Str(args, "path", ""), states.Str(args, "trustee", "")); err != nil {
					return nil, err
				}
				return true, nil
			},
		},
		exec.Module{
			Sig: signature.Signature{
				Module: "win_dacl", Function: "get_inheritance",
				Doc:       "Report whether a path takes entries from its parent.",
				Params:    []signature.Param{req("path", signature.String, "The file or directory.")},
				TestMode:  signature.TestNotApplicable,
				Platforms: winOnly,
				Section:   "15.3",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) {
				return winDACLInherits(states.Str(args, "path", ""))
			},
		},
		exec.Module{
			Sig: signature.Signature{
				Module: "win_dacl", Function: "set_inheritance",
				Doc: "Turn inheritance from the parent on or off.",
				Params: []signature.Param{
					req("path", signature.String, "The file or directory."),
					req("enabled", signature.Bool, "Whether the parent's entries apply."),
					opt("clear", signature.Bool, false,
						"When turning it off, drop what was inherited rather than keeping it as this path's own."),
				},
				Mutates:    true,
				TestMode:   signature.TestReliable,
				Privileges: []string{"root"},
				Platforms:  winOnly,
				Section:    "15.3",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) {
				if c.Test {
					return true, nil
				}
				err := winDACLSetInheritance(
					states.Str(args, "path", ""),
					states.Bool(args, "enabled", true),
					states.Bool(args, "clear", false))
				if err != nil {
					return nil, err
				}
				return true, nil
			},
		},
	)

	r.States.Add(
		states.Module{
			Sig: signature.Signature{
				Module: "win_dacl", Function: "present",
				Doc: "Ensure a trustee has exactly a permission on a path.",
				Params: []signature.Param{
					pathParam,
					req("trustee", signature.String, "The account."),
					opt("permission", signature.String, "read", "The level it should have."),
					opt("applies_to", signature.String, "",
						"What the entry covers. Empty takes the property sheet's own default for a "+
							"directory, this_folder_subfolders_files, and this_folder_only for a file, "+
							"which cannot carry an entry's inheritance onto subfolders it does not have."),
					opt("deny", signature.Bool, false, "Write a deny entry rather than an allow."),
				},
				Mutates:    true,
				TestMode:   signature.TestReliable,
				Privileges: []string{"root"},
				Platforms:  winOnly,
				Section:    "15.5",
			},
			Fn: winDACLPresent,
		},
		states.Module{
			Sig: signature.Signature{
				Module: "win_dacl", Function: "absent",
				Doc: "Ensure a trustee has no entry of its own on a path.",
				Params: []signature.Param{
					pathParam,
					req("trustee", signature.String, "The account."),
				},
				Mutates:    true,
				TestMode:   signature.TestReliable,
				Privileges: []string{"root"},
				Platforms:  winOnly,
				Section:    "15.5",
			},
			Fn: winDACLAbsent,
		},
		states.Module{
			Sig: signature.Signature{
				Module: "win_dacl", Function: "inherit",
				Doc: "Ensure a path does or does not take entries from its parent.",
				Params: []signature.Param{
					pathParam,
					opt("enabled", signature.Bool, true, "Whether the parent's entries apply."),
					opt("clear", signature.Bool, false,
						"When turning it off, drop what was inherited rather than keeping it as this path's own."),
				},
				Mutates:    true,
				TestMode:   signature.TestReliable,
				Privileges: []string{"root"},
				Platforms:  winOnly,
				Section:    "15.5",
			},
			Fn: winDACLInherit,
		},
		states.Module{
			Sig: signature.Signature{
				Module: "win_dacl", Function: "owner",
				Doc: "Ensure a path is owned by an account.",
				Params: []signature.Param{
					pathParam,
					req("owner", signature.String, "The account that should own it."),
				},
				Mutates:    true,
				TestMode:   signature.TestReliable,
				Privileges: []string{"root"},
				Platforms:  winOnly,
				Section:    "15.5",
			},
			Fn: winDACLOwnerState,
		},
	)
}

// winDACLPresent ensures a trustee has exactly the permission asked for.
//
// Exactly, not at least. A state that says an account has `read` and
// leaves a `full_control` entry in place because it satisfies the read
// has not done what the file says, and the difference is the whole
// reason to declare it.
func winDACLPresent(c *exec.Context, args *value.Map) (states.Result, error) {
	path := states.Str(args, "name", "")
	trustee := states.Str(args, "trustee", "")
	permission := states.Str(args, "permission", "read")
	scope := states.Str(args, "applies_to", "")
	deny := states.Bool(args, "deny", false)
	if path == "" || trustee == "" {
		return states.False("win_dacl.present needs a path and a trustee."), nil
	}
	if scope == "" {
		// this_folder_subfolders_files was the default regardless of
		// what name, which asked NTFS to carry an entry's inheritance
		// onto subfolders a plain file cannot have. NTFS answers by
		// dropping both inherit flags from the entry it actually
		// stores, so a file given that default compared its rendering
		// -- "this_folder_only" -- against the declaration's
		// "this_folder_subfolders_files" forever: every run read as a
		// change, Grant ran, and the stored entry came back exactly
		// the same (issue 608 item 5, lead L14). The default now
		// follows the path: a scope that only a container can carry
		// out is not the right default for one that is not a
		// container.
		scope = defaultScope(path)
	}
	kind := "allow"
	if deny {
		kind = "deny"
	}

	current, err := winDACLEntryFor(path, trustee)
	if err != nil {
		return states.False(fmt.Sprintf("The permissions of %s could not be read: %v", path, err)), nil
	}
	// Rendered the same way winsec reads one back -- lowercase, named
	// rather than typed -- so a declaration spelled `Read` or
	// `0x120089` compares equal to winDACLEntryFor's canonical
	// rendering instead of differing by nothing but spelling (the other
	// half of lead L14). canonicalPermissionAndScope is a no-op where
	// win_dacl is not built at all.
	wantPermission, wantScope, err := canonicalPermissionAndScope(permission, scope)
	if err != nil {
		return states.False(err.Error()), nil
	}
	want := fmt.Sprintf("%s %s (%s)", kind, wantPermission, wantScope)
	if current == want {
		return states.True(fmt.Sprintf("%s already has %s on %s.", trustee, want, path)), nil
	}

	changes := value.NewMap(1)
	changes.Set(trustee, states.Change(currentOrNone(current), want))
	if c.Test {
		return states.WouldChange(fmt.Sprintf("%s would have %s on %s.", trustee, want, path), changes), nil
	}
	if err := winDACLGrant(path, trustee, permission, scope, deny); err != nil {
		return states.False(fmt.Sprintf("%s could not be granted %s on %s: %v",
			trustee, want, path, err)), nil
	}
	return states.Changed(fmt.Sprintf("%s now has %s on %s.", trustee, want, path), changes), nil
}

// defaultScope is the applies_to a declaration gets when it does not
// name one. this_folder_subfolders_files for a directory, which is the
// property sheet's own default; this_folder_only for a file, which
// cannot have subfolders for the other default to mean anything, and
// which NTFS confirms by storing an entry's inheritance flags as
// cleared rather than as asked -- confirmed directly on this host with
// ACLFromEntries and a read-back: CONTAINER_INHERIT_ACE | OBJECT_INHERIT_ACE
// asked for, 0 (this_folder_only) stored, on a plain file.
//
// A path that does not exist yet keeps the directory default, which is
// what every version of this function has done; whether the file this
// creates can carry out the declaration is a question for the next run,
// which now at least has a chance to converge once the path exists.
func defaultScope(path string) string {
	if info, err := os.Stat(path); err == nil && !info.IsDir() {
		return "this_folder_only"
	}
	return "this_folder_subfolders_files"
}

// winDACLAbsent ensures a trustee has no entry of its own.
func winDACLAbsent(c *exec.Context, args *value.Map) (states.Result, error) {
	path := states.Str(args, "name", "")
	trustee := states.Str(args, "trustee", "")
	if path == "" || trustee == "" {
		return states.False("win_dacl.absent needs a path and a trustee."), nil
	}

	current, err := winDACLEntryFor(path, trustee)
	if err != nil {
		return states.False(fmt.Sprintf("The permissions of %s could not be read: %v", path, err)), nil
	}
	if current == "" {
		return states.True(fmt.Sprintf("%s has no entry of its own on %s.", trustee, path)), nil
	}

	changes := value.NewMap(1)
	changes.Set(trustee, states.Change(current, "none"))
	if c.Test {
		return states.WouldChange(fmt.Sprintf("%s would lose %s on %s.", trustee, current, path), changes), nil
	}
	if err := winDACLRevoke(path, trustee); err != nil {
		return states.False(fmt.Sprintf("%s could not be revoked on %s: %v", trustee, path, err)), nil
	}
	return states.Changed(fmt.Sprintf("%s no longer has an entry on %s.", trustee, path), changes), nil
}

// winDACLInherit ensures inheritance is on or off.
func winDACLInherit(c *exec.Context, args *value.Map) (states.Result, error) {
	path := states.Str(args, "name", "")
	if path == "" {
		return states.False("win_dacl.inherit needs a path."), nil
	}
	want := states.Bool(args, "enabled", true)
	clear := states.Bool(args, "clear", false)

	current, err := winDACLInherits(path)
	if err != nil {
		return states.False(fmt.Sprintf("The permissions of %s could not be read: %v", path, err)), nil
	}
	if current == want {
		return states.True(fmt.Sprintf("%s already %s its parent's permissions.",
			path, inheritWord(want))), nil
	}

	changes := value.NewMap(1)
	changes.Set("inheritance", states.Change(current, want))
	if c.Test {
		return states.WouldChange(fmt.Sprintf("%s would %s its parent's permissions.",
			path, inheritWord(want)), changes), nil
	}
	if err := winDACLSetInheritance(path, want, clear); err != nil {
		return states.False(fmt.Sprintf("The inheritance of %s could not be changed: %v", path, err)), nil
	}
	return states.Changed(fmt.Sprintf("%s now %s its parent's permissions.",
		path, inheritWord(want)), changes), nil
}

// winDACLOwnerState ensures a path is owned by an account.
func winDACLOwnerState(c *exec.Context, args *value.Map) (states.Result, error) {
	path := states.Str(args, "name", "")
	want := states.Str(args, "owner", "")
	if path == "" || want == "" {
		return states.False("win_dacl.owner needs a path and an owner."), nil
	}

	current, err := winDACLGetOwner(path)
	if err != nil {
		return states.False(fmt.Sprintf("The owner of %s could not be read: %v", path, err)), nil
	}
	if sameAccount(current, want) {
		return states.True(fmt.Sprintf("%s is already owned by %s.", path, current)), nil
	}

	changes := value.NewMap(1)
	changes.Set("owner", states.Change(current, want))
	if c.Test {
		return states.WouldChange(fmt.Sprintf("%s would be owned by %s.", path, want), changes), nil
	}
	if err := winDACLSetOwner(path, want); err != nil {
		return states.False(fmt.Sprintf("The owner of %s could not be changed: %v", path, err)), nil
	}
	return states.Changed(fmt.Sprintf("%s is now owned by %s.", path, want), changes), nil
}

func inheritWord(on bool) string {
	if on {
		return "inherits"
	}
	return "does not inherit"
}

func currentOrNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

// sameAccount compares two account names the way Windows does.
//
// By SID first: `Administrators` and `BUILTIN\Administrators` resolve
// to the same SID, and so do a SID's own string form and the name it
// resolves to -- `S-1-5-21-...-1001` and `ED-PC\ed` are one account,
// which the bare-name comparison alone never sees, since the SID side
// has no backslash to split on (issue 608 item 5, lead L15's "a SID
// never equals a name" half).
//
// Only when a side does not resolve -- a SID from a domain this
// machine cannot reach, or an account that no longer exists -- does
// this fall back to comparing the bare name case-insensitively, which
// is the whole of what the comparison used to do. That fallback is
// also where this stays wrong for the case leads L15 named: `CORP\ed`
// and `HOST\ed`, two different accounts that merely share a short
// name, compare equal when one side's domain cannot be resolved here
// -- not demonstrated on this host, which is not domain-joined and has
// no second machine or domain to produce a genuine collision with, but
// true of the fallback by construction once two different domains
// both fail to resolve to the same SID some other way.
func sameAccount(a, b string) bool {
	if strings.EqualFold(a, b) {
		return true
	}
	if same, ok := sameAccountBySID(a, b); ok {
		return same
	}
	return strings.EqualFold(bareAccount(a), bareAccount(b))
}

func bareAccount(s string) string {
	if i := strings.LastIndex(s, `\`); i >= 0 {
		return s[i+1:]
	}
	return s
}
