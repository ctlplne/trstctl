// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package relay

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/connector"
)

// A file that was handed to another account is a difference, and putting the access back
// returns it. Only the superuser may hand a file over, so this runs where the test is root.
func TestManagedFileGivenToAnotherUserIsReported(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("changing the owner of a file needs the superuser")
	}
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "listener.key")
	if err := os.WriteFile(path, []byte("public test bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	want, _, err := readManagedFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(path, 65534, 65534); err != nil {
		t.Fatal(err)
	}
	differences, _, _ := compareManagedFile(want)
	if !slices.Contains(differences, transport.ManagedFileOwner) {
		t.Fatalf("differences = %v, want the owner", differences)
	}
	if err := restoreAccess(connector.LocalOpsConfig{AllowedRoots: []string{root}}, path, want); err != nil {
		t.Fatal(err)
	}
	if differences, _, _ := compareManagedFile(want); len(differences) != 0 {
		t.Fatalf("after putting the access back: %v", differences)
	}
}
