package winsec

import (
	"fmt"

	"golang.org/x/sys/windows"
)

// trustedInstaller is the account Windows' own files and links belong to.
const trustedInstaller = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"

// LinkOwnerUntrusted names the owner of the symbolic link at path when it
// is not SYSTEM, Administrators, TrustedInstaller or this process's
// account, and returns "" when it is one of them.
//
// The link itself is opened, as a reparse point: GetNamedSecurityInfo on
// the path follows the link and answers for its target, which is the one
// object whose owner does not matter here. A link a standard user made
// is owned by that user, and the node, running as SYSTEM, followed it
// and wrote a state's contents wherever it pointed (finding 124 of the
// 2026-12-10 audit, DIVERGENCE 5.929).
func LinkOwnerUntrusted(path string) (string, error) {
	wide, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return "", err
	}
	h, err := windows.CreateFile(wide, windows.READ_CONTROL,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return "", fmt.Errorf("opening the link %s to read its owner: %w", path, err)
	}
	defer windows.CloseHandle(h)
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return "", fmt.Errorf("reading the owner of the link %s: %w", path, err)
	}
	own, _, err := sd.Owner()
	if err != nil {
		return "", fmt.Errorf("reading the owner of the link %s: %w", path, err)
	}
	trusted, err := wellKnown()
	if err != nil {
		return "", err
	}
	if user, err := windows.GetCurrentProcessToken().GetTokenUser(); err == nil {
		trusted = append(trusted, user.User.Sid)
	}
	if installer, err := windows.StringToSid(trustedInstaller); err == nil {
		trusted = append(trusted, installer)
	}
	if isAnyOf(own, trusted) {
		return "", nil
	}
	return describe(own), nil
}
