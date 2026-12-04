// SPDX-License-Identifier: BUSL-1.1

package secretscan

import (
	"os"
	"path/filepath"
	"testing"
)

// M0062: line lookups and decoy matching on one file share a single read.
func TestM0062FileCacheReadsEachFileOnce(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "app.env")
	if err := os.WriteFile(path, []byte("one\nTOKEN=decoy-value-123\nthree\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	known := []KnownValue{{ID: "d1", Name: "decoy", Value: []byte("decoy-value-123")}}
	cache := NewFileCache()
	defer cache.Close()
	if got, err := cache.ReadFindingLine(root, "app.env", 2, 0); err != nil || string(got.Text) != "TOKEN=decoy-value-123" {
		t.Fatalf("line = %q, %v", got.Text, err)
	}
	// With the file gone, only a shared read can still answer.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if d, ok := cache.MatchKnownValue(root, "app.env", 2, known); !ok || d.ID != "d1" {
		t.Fatalf("decoy not matched from the shared read: %v %v", d, ok)
	}
	if _, err := cache.ReadFindingLine(root, "app.env", 3, 0); err != nil {
		t.Fatalf("second line lookup read the file again: %v", err)
	}
	cache.Close()
	if _, err := cache.Read(root, "app.env"); err == nil {
		t.Fatal("Close kept the file")
	}
}
