// SPDX-License-Identifier: MIT

package embeddedpostgres

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// N0262: a cache name another local user created first is reported as such, so
// the caller can move to a private root; an archive copy another user placed
// that is not the pinned bytes is skipped, not fatal.
func TestN0262ForeignCacheEntryIsDistinguished(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "squatted"), 0o700); err != nil {
		t.Fatal(err)
	}
	real := cacheChildOwned
	t.Cleanup(func() { cacheChildOwned = real })
	cacheChildOwned = func(info os.FileInfo) bool { return info.Name() != "squatted" && real(info) }
	if _, err := OpenVerifiedCache(root, "squatted", "child"); !errors.Is(err, ErrCacheForeignOwner) {
		t.Fatalf("a foreign cache entry = %v, want ErrCacheForeignOwner", err)
	}
	cache, err := OpenVerifiedCache(root, "own", "child")
	if err != nil {
		t.Fatalf("an owned cache path: %v", err)
	}
	_ = cache.Close()
	if err := os.Chmod(filepath.Join(root, "own"), 0o777); err != nil { // #nosec G302 -- the negative control needs a shared-writable directory (CWE-732)
		t.Fatal(err)
	}
	if _, err := OpenVerifiedCache(root, "own", "child"); err == nil || errors.Is(err, ErrCacheForeignOwner) {
		t.Fatalf("an owned but shared-writable entry = %v, want a plain refusal", err)
	}
}
