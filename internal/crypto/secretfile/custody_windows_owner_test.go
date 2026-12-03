// SPDX-License-Identifier: BUSL-1.1

//go:build windows

package secretfile

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// C0420: the owner of a secret can always rewrite its DACL, so only this
// account, Local System and Administrators are acceptable owners.
func TestWindowsOnlyTrustedAccountsMayOwnSecrets(t *testing.T) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	for sid, want := range map[string]bool{
		user.User.Sid.String():  true,
		"S-1-5-18":              true,
		"S-1-5-32-544":          true,
		"S-1-5-32-545":          false, // Users
		"S-1-1-0":               false, // Everyone
		windowsTrustedInstaller: false,
	} {
		owner, err := windows.StringToSid(sid)
		if err != nil {
			t.Fatal(err)
		}
		if got := windowsTrustedOwner(owner, user.User.Sid); got != want {
			t.Errorf("owner %s trusted = %v, want %v", sid, got, want)
		}
	}
	if windowsTrustedOwner(nil, user.User.Sid) {
		t.Error("a path with no owner was trusted")
	}
}

func TestWindowsParentOpenToOthersIsRefused(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "sealing.key")
	if err := Create(path, []byte("secret")); err != nil {
		t.Fatalf("Create in a private directory: %v", err)
	}
	if _, err := Load(path); err != nil {
		t.Fatalf("Load from a private directory: %v", err)
	}
	// Users may add entries: enough to plant state beside the key.
	setTestDACL(t, dir, "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;OW)(A;;0x6;;;BU)")
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "parent directory") {
		t.Fatalf("Load from a directory Users can write = %v, want a parent directory refusal", err)
	}
	if err := SecurePrivateDirectory(dir); err != nil {
		t.Fatalf("SecurePrivateDirectory: %v", err)
	}
	if _, err := Load(path); err != nil {
		t.Fatalf("Load after the directory was made private: %v", err)
	}
	// Delete-child lets the holder swap the key file itself.
	setTestDACL(t, dir, "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;OW)(A;;0x40;;;WD)")
	if _, err := Load(path); err == nil {
		t.Fatal("Load accepted a directory where Everyone may delete entries")
	}
}

func setTestDACL(t *testing.T, path, sddl string) {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
}
