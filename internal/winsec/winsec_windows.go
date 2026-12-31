//go:build windows

package winsec

import (
	"fmt"

	"golang.org/x/sys/windows"
)

// fullControl is what each of the three permitted trustees gets: the
// same authority mode 0600 gives a unix owner, which is everything.
const fullControl = windows.GENERIC_ALL

// harmless is the whole of what an entry may grant another account and
// leave a file private: waiting on its handle, and reading its size and
// times. Everything else is reported.
//
// This was the other way round, a list of the rights that count
// ("readish"), and the list was short. An account granted only DELETE,
// FILE_APPEND_DATA, FILE_WRITE_ATTRIBUTES or FILE_WRITE_EA was not
// reported, though DELETE alone lets it remove a key file and put
// another in its place, and FILE_APPEND_DATA lets it add a line to one.
// Shown on a windows-2022 runner (issue 608 item 3, DIVERGENCE 5.621).
// Naming what is safe rather than what is dangerous means a right
// nobody thought of is reported rather than missed.
const harmless = windows.SYNCHRONIZE | windows.FILE_READ_ATTRIBUTES

// wellKnown returns the SIDs that are allowed to reach any file halostat
// keeps private: the machine account services run as, and the group
// that could take ownership of the file regardless of what the list
// says. Excluding them would be theatre.
func wellKnown() ([]*windows.SID, error) {
	system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return nil, fmt.Errorf("looking up the SYSTEM account: %w", err)
	}
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return nil, fmt.Errorf("looking up the Administrators group: %w", err)
	}
	return []*windows.SID{system, admins}, nil
}

// owner reads a file's owner.
func owner(path string) (*windows.SID, error) {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return nil, fmt.Errorf("reading the owner of %s: %w", path, err)
	}
	sid, _, err := sd.Owner()
	if err != nil {
		return nil, fmt.Errorf("reading the owner of %s: %w", path, err)
	}
	return sid, nil
}

// Restrict replaces path's access control list with one that grants the
// file's owner, SYSTEM and Administrators full control and grants
// nobody else anything.
//
// The list is marked protected, so the entries the parent directory
// would otherwise contribute — which is how a file under a
// world-readable directory becomes world-readable — do not apply.
func Restrict(path string) error {
	own, err := trustedOwner(path)
	if err != nil {
		return err
	}
	trustees, err := wellKnown()
	if err != nil {
		return err
	}
	trustees = append([]*windows.SID{own}, trustees...)

	entries := make([]windows.EXPLICIT_ACCESS, 0, len(trustees))
	for _, sid := range trustees {
		entries = append(entries, windows.EXPLICIT_ACCESS{
			AccessPermissions: fullControl,
			AccessMode:        windows.GRANT_ACCESS,
			Inheritance:       windows.NO_INHERITANCE,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_UNKNOWN,
				TrusteeValue: windows.TrusteeValueFromSID(sid),
			},
		})
	}
	acl, err := windows.ACLFromEntries(entries, nil)
	if err != nil {
		return fmt.Errorf("building an access control list for %s: %w", path, err)
	}
	err = windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, acl, nil)
	if err != nil {
		return fmt.Errorf("restricting %s: %w", path, err)
	}
	return nil
}

// Others lists the accounts, beyond the owner and the two well-known
// ones, that are granted enough to read or alter path. It is empty for a
// file only its owner can reach.
//
// The names are resolved because the error a caller writes has to be
// actionable, and an unresolved SID in a message sends the reader to a
// search engine rather than to the file.
func Others(path string) ([]string, error) {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return nil, fmt.Errorf("reading the permissions of %s: %w", path, err)
	}
	own, _, err := sd.Owner()
	if err != nil {
		return nil, fmt.Errorf("reading the owner of %s: %w", path, err)
	}
	allowed, err := trustedOwners()
	if err != nil {
		return nil, err
	}
	var out []string
	seen := map[string]bool{}
	if isAnyOf(own, allowed) {
		allowed = append(allowed, own)
	} else {
		// An owner can change the list whatever it says, so an owner
		// that is not trusted is another account with full control.
		name := describe(own)
		seen[name] = true
		out = append(out, name)
	}

	dacl, _, err := sd.DACL()
	if err != nil {
		return nil, fmt.Errorf("reading the permissions of %s: %w", path, err)
	}
	if dacl == nil {
		// A NULL list grants everyone everything. It is the most open a
		// file can be, and it is not the absence of an answer.
		return []string{"Everyone"}, nil
	}

	// An inherit-only entry is reported like any other. Issue 608 said
	// one on a file was reported though it applies to nothing; on the
	// windows-2022 runner NTFS did not keep such an entry on a file at
	// all, so there is nothing to skip there, and on a directory it is
	// what every file later created inside will be given, which is what
	// a directory called private makes a promise about (DIVERGENCE
	// 5.621, TestNTFSDoesNotKeepAnInheritOnlyEntryOnAFile).
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var raw *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &raw); err != nil {
			return nil, fmt.Errorf("reading the permissions of %s: %w", path, err)
		}
		ace := readACE(raw)
		if !ace.allow {
			// A deny entry cannot widen access, so it is not a reason to
			// call a file open.
			//
			// Every allow type counts, not only the plain one. A
			// conditional entry grants whenever its condition holds,
			// and this check cannot evaluate the condition for every
			// account that might meet it; an object entry is reported
			// whether or not its GUID narrows it, for the same reason.
			// Both were skipped, so a file readable by Users under a
			// condition every member of Users meets was private.
			continue
		}
		if ace.mask&^harmless == 0 {
			continue
		}
		if isAnyOf(ace.sid, allowed) {
			continue
		}
		name := describe(ace.sid)
		if !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	return out, nil
}

// isAnyOf reports whether sid is one of the SIDs a private file may
// grant.
// trustedOwner is the owner of path once it is one of trustedOwners: an
// owner may always rewrite the list, so granting the rest of the world
// nothing leaves a squatter's control intact, and the path is taken over
// first, or refused.
func trustedOwner(path string) (*windows.SID, error) {
	own, err := owner(path)
	if err != nil {
		return nil, err
	}
	trusted, err := trustedOwners()
	if err != nil {
		return nil, err
	}
	if isAnyOf(own, trusted) {
		return own, nil
	}
	me := trusted[len(trusted)-1]
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION, me, nil, nil, nil); err != nil {
		return nil, fmt.Errorf("%s is owned by %s, which is neither this account, SYSTEM nor Administrators, "+
			"and taking it over failed; remove it, or give it to Administrators, and start again: %w",
			path, describe(own), err)
	}
	return me, nil
}

// trustedOwners are the accounts a private path may be owned by: SYSTEM,
// Administrators, and the account this process runs as, last.
//
// Restrict granted full control to whoever owned the path, and Others
// took the owner as allowed. %PROGRAMDATA%\Halostat does not exist until
// halostat first runs, and a standard user may create it, so one that did
// kept full control of the node's key, the CA and cached pillar through
// every restriction (finding 93 of the 2026-12-10 audit, DIVERGENCE
// 5.968).
func trustedOwners() ([]*windows.SID, error) {
	out, err := wellKnown()
	if err != nil {
		return nil, err
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, fmt.Errorf("looking up this process's account: %w", err)
	}
	return append(out, user.User.Sid), nil
}

func isAnyOf(sid *windows.SID, allowed []*windows.SID) bool {
	for _, a := range allowed {
		if sid.Equals(a) {
			return true
		}
	}
	return false
}

// describe names a SID the way an administrator would, falling back to
// its string form for one that does not resolve — a deleted account, or
// one from a domain this machine cannot reach.
func describe(sid *windows.SID) string {
	account, domain, _, err := sid.LookupAccount("")
	if err != nil {
		return sid.String()
	}
	if domain == "" {
		return account
	}
	return domain + `\` + account
}

// Owner names the account that owns a path, in the form an
// administrator reads: `DOMAIN\account`, or the SID's string form for
// one that does not resolve.
//
// A Windows file has an owner, and halostat was reporting that it had
// none: addOwnership did nothing off unix, so `file.stats` returned no
// `user` field and `file.get_user` answered "has no owner this platform
// reports" for every file on the platform.
func Owner(path string) (string, error) {
	sid, err := owner(path)
	if err != nil {
		return "", err
	}
	return describe(sid), nil
}

// RestrictDir is Restrict for a directory: the same three trustees, and
// the entries are inherited by what is created inside it.
//
// A directory needs the inheritance flags or the restriction stops at
// the directory itself, and a file written into it afterwards picks up
// whatever the parent above would have given it. That is the difference
// between "this directory is private" and "this directory's name is
// private", and it is the one that matters for a cache of extension
// binaries or a key store.
func RestrictDir(path string) error {
	own, err := trustedOwner(path)
	if err != nil {
		return err
	}
	trustees, err := wellKnown()
	if err != nil {
		return err
	}
	trustees = append([]*windows.SID{own}, trustees...)

	entries := make([]windows.EXPLICIT_ACCESS, 0, len(trustees))
	for _, sid := range trustees {
		entries = append(entries, windows.EXPLICIT_ACCESS{
			AccessPermissions: fullControl,
			AccessMode:        windows.GRANT_ACCESS,
			Inheritance:       windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_UNKNOWN,
				TrusteeValue: windows.TrusteeValueFromSID(sid),
			},
		})
	}
	acl, err := windows.ACLFromEntries(entries, nil)
	if err != nil {
		return fmt.Errorf("building an access control list for %s: %w", path, err)
	}
	err = windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, acl, nil)
	if err != nil {
		return fmt.Errorf("restricting %s: %w", path, err)
	}
	return nil
}
