// SPDX-License-Identifier: BUSL-1.1

package connector

import (
	"os"
	"path/filepath"
	"testing"
)

// A certificate and its key are only valid together. A set with one file that
// cannot be written changes none of them and leaves nothing behind.
func TestAFileSetIsPreparedBeforeTheFirstFileChanges(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := filepath.Join(dir, "server.pem"), filepath.Join(dir, "server.key")
	ops, err := NewLocalOps(LocalOpsConfig{AllowedRoots: []string{dir}})
	if err != nil {
		t.Fatal(err)
	}
	set, ok := ops.(FileSetWriter)
	if !ok {
		t.Fatal("a host cannot write a set of files")
	}
	contents := func() string {
		t.Helper()
		out := ""
		for _, path := range []string{certPath, keyPath} {
			raw, err := os.ReadFile(path) // #nosec G304 -- the test's own files (CWE-22)
			if err != nil {
				t.Fatal(err)
			}
			out += string(raw) + " "
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 2 {
			t.Fatalf("the folder holds %d entries, want the two files", len(entries))
		}
		return out
	}
	if err := set.WriteFiles([]FileWrite{{certPath, []byte("cert1")}, {keyPath, []byte("key1")}}); err != nil {
		t.Fatal(err)
	}
	if got := contents(); got != "cert1 key1 " {
		t.Fatalf("after the first set: %s", got)
	}
	missing := filepath.Join(dir, "missing", "server.key")
	if err := set.WriteFiles([]FileWrite{{certPath, []byte("cert2")}, {missing, []byte("key2")}}); err == nil {
		t.Fatal("a set with a file in a missing folder was accepted")
	}
	if got := contents(); got != "cert1 key1 " {
		t.Fatalf("a refused set changed the files: %s", got)
	}
	if err := set.WriteFiles([]FileWrite{{certPath, []byte("cert2")}, {keyPath, []byte("key2")}}); err != nil {
		t.Fatal(err)
	}
	if got := contents(); got != "cert2 key2 " {
		t.Fatalf("after the second set: %s", got)
	}
}
