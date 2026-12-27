// SPDX-License-Identifier: BUSL-1.1

package connector_test

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/connector"
)

// A crash in the middle of a delivery leaves hidden files with private keys. They are
// removed, and a kept previous file that is still the live file under its own name
// keeps its bytes.
func TestLeftoversOfAnInterruptedDeliveryAreRemoved(t *testing.T) {
	root := t.TempDir()
	if resolved, err := filepath.EvalSymlinks(root); err == nil {
		root = resolved
	}
	folder := filepath.Join(root, "tls")
	if err := os.Mkdir(folder, 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(name string) string {
		t.Helper()
		path := filepath.Join(folder, name)
		if err := os.WriteFile(path, []byte("key material"), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	live := write("site.key")
	staged := write(".trstctl-credential-" + uuid.NewString())
	alone := write(".trstctl-previous-" + uuid.NewString())
	linked := filepath.Join(folder, ".trstctl-previous-"+uuid.NewString())
	if err := os.Link(live, linked); err != nil {
		t.Fatal(err)
	}
	other := write(".trstctl-preflight")
	cfg := connector.LocalOpsConfig{AllowedRoots: []string{root}}

	// A purge leaves a file that a delivery may be writing now.
	if err := connector.RemoveStagedLeftoversBeside(cfg, []string{live}, time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(staged); err != nil {
		t.Fatalf("a staged file written just now was removed: %v", err)
	}
	removed, err := connector.RemoveStagedLeftovers(cfg)
	if err != nil || removed != 3 {
		t.Fatalf("removed %d, %v; want the three leftovers", removed, err)
	}
	for _, gone := range []string{staged, alone, linked} {
		if _, err := os.Lstat(gone); !os.IsNotExist(err) {
			t.Errorf("%s is still there", gone)
		}
	}
	if got, err := os.ReadFile(live); err != nil || string(got) != "key material" { // #nosec G304 -- the test's own tempdir (CWE-22)
		t.Errorf("the live file = %q, %v", got, err)
	}
	if _, err := os.Stat(other); err != nil {
		t.Errorf("another hidden file was removed: %v", err)
	}
	write(".trstctl-credential-" + uuid.NewString())
	if err := connector.RemoveStagedLeftoversBeside(cfg, []string{live}, 0); err != nil {
		t.Fatal(err)
	}
	if entries, _ := os.ReadDir(folder); len(entries) != 2 {
		t.Errorf("after the purge the folder holds %d entries", len(entries))
	}
}
