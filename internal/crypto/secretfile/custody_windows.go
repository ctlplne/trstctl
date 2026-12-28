// SPDX-License-Identifier: BUSL-1.1

//go:build windows

package secretfile

import (
	"fmt"
	"os"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// windowsTrustedInstaller owns the volume root and system directories on a
// stock install. It is trusted as a directory owner, never as a secret owner.
const windowsTrustedInstaller = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"

// validateNonUnixParent is the Windows form of the Unix parent check. Every
// ancestor must be owned by the process user, Local System, Administrators or
// TrustedInstaller, and may give nobody else the right to delete or rename
// entries or to change the directory's DACL or owner. A directory owned by
// Local System or TrustedInstaller may let others add entries, as a sticky
// root-owned directory does on Unix (C:\ProgramData is one); any other
// directory may give others no write access at all.
func validateNonUnixParent(path string, info os.FileInfo) error {
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("secretfile: parent %s is a link", path)
	}
	return validateWindowsFolder(path, false)
}

// validateNonUnixFolder is the check behind ValidateFolders: adding entries is
// allowed in every folder.
func validateNonUnixFolder(path string) error { return validateWindowsFolder(path, true) }

func validateWindowsFolder(path string, othersMayAdd bool) error {
	_, owner, dacl, err := windowsPathSecurity(path)
	if err != nil {
		return fmt.Errorf("secretfile: inspect parent %s: %w", path, err)
	}
	if owner == nil || dacl == nil {
		return fmt.Errorf("secretfile: parent directory %s has no owner or DACL", path)
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	trusted := windowsTrustedWriters(user.User.Sid)
	trusted[windowsTrustedInstaller] = struct{}{}
	ownerSID := strings.ToUpper(owner.String())
	if _, ok := trusted[ownerSID]; !ok {
		return fmt.Errorf("secretfile: parent directory %s is owned by %s, not by this account, Local System or Administrators", path, ownerSID)
	}
	trusted["S-1-3-4"] = struct{}{} // Owner Rights: the owner was just checked.
	shared := othersMayAdd || ownerSID == "S-1-5-18" || ownerSID == windowsTrustedInstaller
	aces, err := windowsAllowedACEs(dacl)
	if err != nil {
		return fmt.Errorf("secretfile: inspect parent %s: %w", path, err)
	}
	for _, ace := range aces {
		if ace.Mask == 0 || ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 {
			continue
		}
		sid := windowsACESID(ace)
		if sid == nil || !sid.IsValid() {
			return fmt.Errorf("secretfile: parent directory %s has an unreadable DACL entry", path)
		}
		if _, ok := trusted[strings.ToUpper(sid.String())]; ok {
			continue
		}
		if windowsMaskMayReplaceEntries(ace.Mask) || !shared && windowsMaskMayWrite(ace.Mask) {
			return fmt.Errorf("secretfile: parent directory %s lets %s change it", path, sid.String())
		}
	}
	return nil
}

// windowsMaskMayReplaceEntries reports rights that let a holder remove, rename
// or re-permission a directory or what it holds. Adding an entry is not one.
func windowsMaskMayReplaceEntries(mask windows.ACCESS_MASK) bool {
	const deleteChild = 0x40 // FILE_DELETE_CHILD
	const replace = uint32(windows.GENERIC_ALL | deleteChild | windows.DELETE |
		windows.WRITE_DAC | windows.WRITE_OWNER)
	return uint32(mask)&replace != 0
}

func validateNonUnixFile(path string, _ os.FileInfo) error {
	private, err := privateWindowsPath(path)
	if err != nil {
		return fmt.Errorf("secretfile: inspect %s DACL: %w", path, err)
	}
	if !private {
		return fmt.Errorf("secretfile: %s has an unsafe Windows DACL", path)
	}
	return nil
}

func securePrivateDirectoryPermissions(path string) error { return setWindowsDACL(path, true, false) }
func securePrivateFilePermissions(path string) error      { return setWindowsDACL(path, false, false) }
func securePublicFilePermissions(path string) error       { return setWindowsDACL(path, false, true) }

func privateFilePermissions(path string, _ os.FileInfo) (bool, error) {
	return privateWindowsPath(path)
}

func publicFilePermissions(path string, _ os.FileInfo) (bool, error) {
	return publicWindowsPathTamperSafe(path)
}

func setWindowsDACL(path string, directory, publicRead bool) error {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return fmt.Errorf("secretfile: read process SID: %w", err)
	}
	flags := ""
	if directory {
		flags = "OICI"
	}
	sddl := fmt.Sprintf("D:P(A;%s;FA;;;%s)(A;%s;FA;;;SY)(A;%s;FA;;;BA)",
		flags, user.User.Sid.String(), flags, flags)
	if publicRead {
		sddl += "(A;;GR;;;BU)"
	}
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return fmt.Errorf("secretfile: build protected DACL: %w", err)
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		return fmt.Errorf("secretfile: build protected DACL body: %w", err)
	}
	// The owner can always rewrite a DACL, so a protected DACL means nothing on
	// a path somebody else owns. Refuse it before changing anything.
	if _, owner, _, err := windowsPathSecurity(path); err != nil {
		return fmt.Errorf("secretfile: inspect %s owner: %w", path, err)
	} else if !windowsTrustedOwner(owner, user.User.Sid) {
		return fmt.Errorf("secretfile: %s is owned by another account; remove it or give it to Administrators before use", path)
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, dacl, nil)
}

// windowsTrustedOwner reports whether owner is the process user, Local System
// or Administrators: the only accounts whose ownership of a secret, and so
// whose standing right to rewrite its DACL, is acceptable.
func windowsTrustedOwner(owner, user *windows.SID) bool {
	if owner == nil || !owner.IsValid() {
		return false
	}
	_, ok := windowsTrustedWriters(user)[strings.ToUpper(owner.String())]
	return ok
}

func privateWindowsPath(path string) (bool, error) {
	sd, owner, dacl, err := windowsPathSecurity(path)
	if err != nil || sd == nil || dacl == nil {
		return false, err
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return false, err
	}
	if !windowsTrustedOwner(owner, user.User.Sid) {
		return false, nil
	}
	allowed := windowsTrustedWriters(user.User.Sid)
	allowed["S-1-3-4"] = struct{}{} // Owner Rights: the owner was just checked.
	aces, err := windowsAllowedACEs(dacl)
	if err != nil || len(aces) == 0 {
		return false, err
	}
	for _, ace := range aces {
		if ace.Mask == 0 {
			continue
		}
		sid := windowsACESID(ace)
		if sid == nil || !sid.IsValid() {
			return false, nil
		}
		trustee := strings.ToUpper(sid.String())
		if _, ok := allowed[trustee]; !ok {
			return false, nil
		}
	}
	return true, nil
}

func windowsTrustedWriters(user *windows.SID) map[string]struct{} {
	allowed := map[string]struct{}{
		"S-1-5-18":     {}, // Local System.
		"S-1-5-32-544": {}, // Built-in Administrators.
	}
	if user != nil {
		allowed[strings.ToUpper(user.String())] = struct{}{}
	}
	return allowed
}

func publicWindowsPathTamperSafe(path string) (bool, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return false, err
	}
	return tamperSafeFor(path, user.User.Sid)
}

// tamperSafeFor judges path as a process of account would; nil leaves only
// Local System and Administrators.
func tamperSafeFor(path string, account *windows.SID) (bool, error) {
	_, owner, dacl, err := windowsPathSecurity(path)
	if err != nil {
		return false, err
	}
	return tamperSafe(owner, dacl, account)
}

// OpenFileTamperSafe is PublicFileTamperSafe for a file that is already open,
// so that what is judged is what is read.
func OpenFileTamperSafe(f *os.File) (bool, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return false, err
	}
	sd, err := windows.GetSecurityInfo(windows.Handle(f.Fd()), windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return false, err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return false, err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return false, err
	}
	return tamperSafe(owner, dacl, user.User.Sid)
}

func tamperSafe(owner *windows.SID, dacl *windows.ACL, account *windows.SID) (bool, error) {
	if dacl == nil || !windowsTrustedOwner(owner, account) {
		return false, nil
	}
	allowedWriters := windowsTrustedWriters(account)
	allowedWriters["S-1-3-4"] = struct{}{} // Owner Rights: the owner was just checked.
	aces, err := windowsAllowedACEs(dacl)
	if err != nil || len(aces) == 0 {
		return false, err
	}
	for _, ace := range aces {
		if ace.Mask == 0 {
			continue
		}
		sid := windowsACESID(ace)
		if sid == nil || !sid.IsValid() {
			return false, nil
		}
		trustee := strings.ToUpper(sid.String())
		if _, ok := allowedWriters[trustee]; ok {
			continue
		}
		if windowsMaskMayWrite(ace.Mask) {
			return false, nil
		}
	}
	return true, nil
}

func windowsPathSecurity(path string) (*windows.SECURITY_DESCRIPTOR, *windows.SID, *windows.ACL, error) {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil || sd == nil {
		return sd, nil, nil, err
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		return sd, nil, dacl, err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return sd, nil, dacl, err
	}
	return sd, owner, dacl, nil
}

func windowsAllowedACEs(dacl *windows.ACL) ([]*windows.ACCESS_ALLOWED_ACE, error) {
	aces := make([]*windows.ACCESS_ALLOWED_ACE, 0, dacl.AceCount)
	for index := uint16(0); index < dacl.AceCount; index++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, uint32(index), &ace); err != nil {
			return nil, err
		}
		if ace == nil {
			return nil, fmt.Errorf("secretfile: Windows DACL contains a nil ACE")
		}
		switch ace.Header.AceType {
		case windows.ACCESS_ALLOWED_ACE_TYPE:
			aces = append(aces, ace)
		case windows.ACCESS_DENIED_ACE_TYPE:
			// A deny ACE grants no mutation authority and is safe to ignore.
		default:
			// Object/callback/conditional allow ACEs have a different SID
			// layout. Refuse them instead of interpreting the wrong bytes.
			return nil, fmt.Errorf("secretfile: Windows DACL contains unsupported ACE type %d", ace.Header.AceType)
		}
	}
	return aces, nil
}

func windowsACESID(ace *windows.ACCESS_ALLOWED_ACE) *windows.SID {
	return (*windows.SID)(unsafe.Pointer(&ace.SidStart))
}

func windowsMaskMayWrite(mask windows.ACCESS_MASK) bool {
	const readOnly = uint32(windows.GENERIC_READ | windows.GENERIC_EXECUTE |
		windows.FILE_READ_DATA | windows.FILE_READ_EA | windows.FILE_READ_ATTRIBUTES |
		windows.FILE_EXECUTE | windows.READ_CONTROL | windows.SYNCHRONIZE)
	// Anything beyond the exact read/execute/control set is conservatively
	// treated as mutation authority. This includes generic/full write, append,
	// delete, DACL/owner changes, and any future mask this verifier does not know.
	return uint32(mask)&^readOnly != 0
}

// OwnedByTrustedAccount refuses a path that another account than this one,
// Local System or Administrators owns: an owner can always open it again.
func OwnedByTrustedAccount(path string) error {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	_, owner, _, err := windowsPathSecurity(path)
	if err != nil {
		return fmt.Errorf("secretfile: inspect %s owner: %w", path, err)
	}
	if !windowsTrustedOwner(owner, user.User.Sid) {
		return fmt.Errorf("secretfile: %s is owned by another account", path)
	}
	return nil
}

// GiveToAdministrators hands a folder that an administrator just made to the
// Administrators group, so that a service running as Local System accepts it.
// A process without elevation leaves it, and a folder of another account is
// left to the checks that refuse it.
func GiveToAdministrators(path string) error {
	token := windows.GetCurrentProcessToken()
	if !token.IsElevated() {
		return nil
	}
	user, err := token.GetTokenUser()
	if err != nil {
		return err
	}
	_, owner, _, err := windowsPathSecurity(path)
	if err != nil {
		return fmt.Errorf("secretfile: inspect %s owner: %w", path, err)
	}
	if owner == nil || !owner.Equals(user.User.Sid) {
		return nil
	}
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION, admins, nil, nil, nil)
}

func tamperSafeForService(path string) (bool, error) { return tamperSafeFor(path, nil) }

// ShareWithServices makes a file that an elevated administrator wrote one that
// a service of Local System accepts: owned by Administrators, written by them
// and by Local System only, read by every user. Without elevation it does
// nothing, and the checks that read the file judge it as it is.
func ShareWithServices(path string) error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return nil
	}
	sd, err := windows.SecurityDescriptorFromString("O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;GR;;;BU)")
	if err != nil {
		return fmt.Errorf("secretfile: build protected DACL: %w", err)
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		owner, nil, dacl, nil)
}
