// SPDX-License-Identifier: BUSL-1.1
//go:build unix

package server

import (
	_ "embed"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
)

//go:embed testdata/bundled-pg/verified-postgres-fixture.txz
var bundledPGHarmlessArchive []byte

func TestBundledPostgresOfflinePreflightUsesLocalArchive(t *testing.T) {
	for _, kind := range []string{"default", "cache-root", "explicit", "missing", "tampered"} {
		t.Run(kind, func(t *testing.T) {
			root, _ := bundledPGTestRoot(t)
			private := t.TempDir()
			source := t.TempDir()
			if kind == "default" {
				source = root
			}
			t.Setenv("TMPDIR", root)
			setBundledPGFixturePin(t, bundledPGHarmlessArchive)
			identity, err := bundledPGArchiveIdentity()
			if err != nil {
				t.Fatal(err)
			}
			child := identity.OS + "-" + identity.Arch + "-" + string(identity.Version) + "-" + identity.SHA256
			local := filepath.Join(source, "trstctl-pg-archives", child)
			if err := os.MkdirAll(local, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(bundledPGCacheArchive(local), bundledPGHarmlessArchive, 0600); err != nil {
				t.Fatal(err)
			}
			if kind != "default" {
				t.Setenv("TRSTCTL_BUNDLED_PG_CACHE_ROOT", source)
			}
			if kind == "explicit" {
				t.Setenv("TRSTCTL_BUNDLED_PG_ARCHIVE_DIR", local)
				t.Setenv("TRSTCTL_BUNDLED_PG_CACHE_ROOT", root)
			}
			if kind == "missing" || kind == "tampered" {
				// An explicit source must never silently fall back to the valid local cache.
				override := t.TempDir()
				t.Setenv("TRSTCTL_BUNDLED_PG_ARCHIVE_DIR", override)
				if kind == "tampered" {
					if err := os.WriteFile(bundledPGCacheArchive(override), []byte("wrong archive"), 0600); err != nil {
						t.Fatal(err)
					}
				}
			}
			_, _, stop, err := startBundledPostgresForCache(config.Postgres{DataDir: filepath.Join(private, "data"), Port: bundledPGTestPort(t)}, nil, private, true)
			if stop != nil || err == nil {
				t.Fatalf("unexpected offline start: %v", err)
			}
			dst := bundledPGCacheArchive(filepath.Join(private, "trstctl-pg-archives", child))
			if kind == "missing" || kind == "tampered" {
				if !strings.Contains(err.Error(), "TRSTCTL_BUNDLED_PG_ARCHIVE_DIR") || !strings.Contains(err.Error(), filepath.Base(dst)) || !strings.Contains(err.Error(), "offline") {
					t.Fatalf("missing offline recovery instructions: %v", err)
				}
				if kind == "tampered" && !strings.Contains(err.Error(), "provenance check FAILED") {
					t.Fatalf("wrong refusal: %v", err)
				}
				if _, probe := os.Lstat(dst); !os.IsNotExist(probe) {
					t.Fatalf("invalid source published: %v", probe)
				}
				return
			}
			if !strings.Contains(err.Error(), "verified harmless fixture") || !strings.Contains(err.Error(), "exit status 86") {
				t.Fatalf("offline preflight did not reach verified initializer: %v", err)
			}
			for _, file := range []string{bundledPGCacheArchive(local), dst} {
				if ok, err := verifyArchiveFileAgainst(file, identity.SHA256); err != nil || !ok {
					t.Fatalf("archive %s not intact: %v", file, err)
				}
			}
		})
	}
}

// A machine that ran a release which kept no archive has none when the next one checks its
// backup, so the check may get it. A folder that the operator names is the only source.
func TestPreflightDownloadsPostgreSQLOnlyWhereNoneIsHereAndNoneIsNamed(t *testing.T) {
	root := t.TempDir()
	t.Setenv("TMPDIR", root)
	t.Setenv("HOME", root)
	t.Setenv("XDG_CACHE_HOME", filepath.Join(root, "cache"))
	t.Setenv("TRSTCTL_BUNDLED_PG_CACHE_ROOT", "")
	t.Setenv("TRSTCTL_BUNDLED_PG_ARCHIVE_DIR", "")
	if sources, here := bundledPGPreflightSources("child"); here {
		t.Fatalf("an empty computer has the archive in %v", sources)
	}
	kept := filepath.Join(root, "trstctl-pg-archives", "child")
	if err := os.MkdirAll(kept, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bundledPGCacheArchive(kept), []byte("an archive, checked later"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, here := bundledPGPreflightSources("child"); !here {
		t.Fatal("the archive that an earlier start kept is not used")
	}
	t.Setenv("TRSTCTL_BUNDLED_PG_ARCHIVE_DIR", t.TempDir())
	if sources, here := bundledPGPreflightSources("child"); !here || len(sources) != 1 {
		t.Fatalf("beside a named folder the check looks in %v, download %v", sources, !here)
	}
}

func TestBundledPostgresCacheRootOverrideStillChecksAnchor(t *testing.T) {
	root := t.TempDir()
	t.Setenv("TRSTCTL_BUNDLED_PG_CACHE_ROOT", root)
	if got := bundledPGCacheRoot(); got != root {
		t.Fatalf("bundled postgres cache root = %q, want %q", got, root)
	}
	if err := os.Chmod(root, 0777); err != nil { // #nosec G302 -- adversarial test anchor must be writable to prove the verifier rejects it (CWE-732)
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(root, 0700) }) // #nosec G302 -- restore the private directory's required execute bit (CWE-732)
	_, _, err := startBundledPostgres(config.Postgres{Mode: config.PostgresBundled, DataDir: t.TempDir(), Port: 5432})
	if err == nil || !strings.Contains(err.Error(), "postgres cache anchor must be private or a trusted sticky temporary directory") {
		t.Fatalf("unsafe override anchor accepted: %v", err)
	}
	for _, want := range []string{root, "TRSTCTL_BUNDLED_PG_CACHE_ROOT", "0700"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("cache error lacks %q: %v", want, err)
		}
	}
}

// The archive and local pin in these tests are synthetic. No PostgreSQL server
// exists in the fixture: initdb prints one marker line and exits86, and the other
// two executables also only print that line and exit86.
func TestBundledPostgresRejectsUnrelatedExtractedCache(t *testing.T) {
	root, fixture := bundledPGTestRoot(t)
	t.Setenv("TMPDIR", root)
	cacheDir := filepath.Join(root, "trstctl-pg-bin")
	if err := os.MkdirAll(filepath.Join(cacheDir, "bin"), 0700); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(root, "untrusted.marker")
	t.Setenv("TRSTCTL_PG_TEST_MARKER", marker)
	script := []byte("#!/bin/sh\nprintf 'untrusted-executed\\n' > \"$TRSTCTL_PG_TEST_MARKER\"\nexit 86\n")
	// The harmless marker must be executable for this negative control to detect
	// a provenance bypass. Rooted writes keep it inside the private test tree.
	if err := fixture.WriteFile("trstctl-pg-bin/bin/initdb", script, 0700); err != nil {
		t.Fatal(err)
	}
	// Authenticated fixture bytes do not form an archive and cannot justify any
	// existing executable. The legacy implementation nevertheless runs bin/.
	trusted := []byte("controlled authenticated fixture; no executable or TAR")
	setBundledPGFixturePin(t, trusted)
	if err := os.WriteFile(bundledPGCacheArchive(cacheDir), trusted, 0600); err != nil {
		t.Fatal(err)
	}
	_, stop, err := startBundledPostgres(config.Postgres{DataDir: filepath.Join(root, "data"), Port: bundledPGTestPort(t)})
	if err == nil || stop != nil {
		t.Fatal("invalid archive accepted")
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatal("untrusted cached executable ran despite unrelated archive")
	}
	if data, err := fixture.ReadFile("trstctl-pg-bin/bin/initdb"); err != nil || string(data) != string(script) {
		t.Fatal("legacy cache was modified")
	}
}

func TestBundledPostgresAuthenticatedFixtureReachesInitializerAndCleansUp(t *testing.T) {
	root, _ := bundledPGTestRoot(t)
	t.Setenv("TMPDIR", root)
	cacheDir := filepath.Join(root, "trstctl-pg-bin")
	if err := os.MkdirAll(cacheDir, 0700); err != nil {
		t.Fatal(err)
	}
	setBundledPGFixturePin(t, bundledPGHarmlessArchive)
	if err := os.WriteFile(bundledPGCacheArchive(cacheDir), bundledPGHarmlessArchive, 0600); err != nil {
		t.Fatal(err)
	}
	_, stop, err := startBundledPostgres(config.Postgres{DataDir: filepath.Join(root, "data"), Port: bundledPGTestPort(t)})
	if err == nil || stop != nil || !strings.Contains(err.Error(), "verified harmless fixture") || !strings.Contains(err.Error(), "exit status 86") {
		t.Fatalf("verified fixture did not reach initializer: %v", err)
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), "trstctl-pg-verified-") || strings.HasPrefix(entry.Name(), "embedded_postgres_log") {
			t.Fatal("failed initializer leaked owned executable tree or log")
		}
	}
}

// CI-L47: an archive directory outside the cache root, read-only, is the
// archive's source; the authenticated fixture reaches its initializer from it
// with nothing downloaded.
func TestBundledPostgresArchiveDirIsAReadOnlySource(t *testing.T) {
	root, _ := bundledPGTestRoot(t)
	t.Setenv("TMPDIR", root)
	source := t.TempDir()
	setBundledPGFixturePin(t, bundledPGHarmlessArchive)
	if err := os.WriteFile(bundledPGCacheArchive(source), bundledPGHarmlessArchive, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(source, 0500); err != nil { // #nosec G302 -- the source is read-only, as a mount another user owns would be (CWE-732)
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(source, 0700) }) // #nosec G302 -- let TempDir remove it (CWE-732)
	t.Setenv("TRSTCTL_BUNDLED_PG_ARCHIVE_DIR", source)
	if got := bundledPGArchiveDir(root); got != source {
		t.Fatalf("archive dir = %q, want %q", got, source)
	}
	_, stop, err := startBundledPostgres(config.Postgres{DataDir: filepath.Join(root, "data"), Port: bundledPGTestPort(t)})
	if err == nil || stop != nil || !strings.Contains(err.Error(), "verified harmless fixture") || !strings.Contains(err.Error(), "exit status 86") {
		t.Fatalf("the archive dir's fixture did not reach the initializer: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "trstctl-pg-bin")); !os.IsNotExist(err) {
		t.Fatalf("the cache root's own archive source was used or created: %v", err)
	}
}

// A real committed pin must reject a mismatched archive before an adjacent
// cached executable can run. This path needs no network or synthetic pin.
func TestBundledPostgresRejectsMismatchedArchiveBeforeCachedInit(t *testing.T) {
	root, fixture := bundledPGTestRoot(t)
	t.Setenv("TMPDIR", root)
	cacheDir := filepath.Join(root, "trstctl-pg-bin")
	if err := os.MkdirAll(filepath.Join(cacheDir, "bin"), 0700); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(root, "untrusted.marker")
	t.Setenv("TRSTCTL_PG_TEST_MARKER", marker)
	script := []byte("#!/bin/sh\nprintf 'untrusted-executed\\n' > \"$TRSTCTL_PG_TEST_MARKER\"\nexit 86\n")
	// See the executable negative control above: no real database is involved.
	if err := fixture.WriteFile("trstctl-pg-bin/bin/initdb", script, 0700); err != nil {
		t.Fatal(err)
	}
	archivePath := bundledPGCacheArchive(cacheDir)
	mismatched := []byte("mismatched archive; never the committed PostgreSQL bytes")
	if err := os.WriteFile(archivePath, mismatched, 0600); err != nil {
		t.Fatal(err)
	}
	dsn, stop, err := startBundledPostgres(config.Postgres{DataDir: filepath.Join(root, "data"), Port: bundledPGTestPort(t)})
	if err == nil || !strings.Contains(err.Error(), "provenance check FAILED") || dsn != "" || stop != nil {
		t.Fatalf("mismatched archive startup result: %v", err)
	}
	if _, err := os.Lstat(marker); !os.IsNotExist(err) {
		t.Fatal("mismatched archive allowed cached initdb execution")
	}
	if data, err := fixture.ReadFile("trstctl-pg-bin/bin/initdb"); err != nil || string(data) != string(script) {
		t.Fatal("legacy executable changed")
	}
	if data, err := fixture.ReadFile(filepath.Join("trstctl-pg-bin", filepath.Base(archivePath))); err != nil || string(data) != string(mismatched) {
		t.Fatal("mismatched legacy archive changed")
	}
}

func bundledPGTestRoot(t *testing.T) (string, *os.Root) {
	t.Helper()
	// Exercise this test's archive even when the caller has an offline cache.
	t.Setenv("TRSTCTL_BUNDLED_PG_ARCHIVE_DIR", "")
	t.Setenv("TRSTCTL_BUNDLED_PG_CACHE_ROOT", "")
	// TempDir creates a private directory with mode 0700.
	path := t.TempDir()
	root, err := os.OpenRoot(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	})
	return path, root
}

func setBundledPGFixturePin(t *testing.T, archive []byte) {
	t.Helper()
	key := runtime.GOOS + "-" + archiveArch()
	old, exists := bundledPGTxzSHA256[key]
	bundledPGTxzSHA256[key] = crypto.SHA256Hex(archive)
	t.Cleanup(func() {
		if exists {
			bundledPGTxzSHA256[key] = old
		} else {
			delete(bundledPGTxzSHA256, key)
		}
	})
}

func bundledPGTestPort(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	return port
}

// A configured port must not wrap during conversion and start another database.
func TestBundledPostgresRejectsInvalidPortBeforeAcquisition(t *testing.T) {
	for _, port := range []int{-1, 65536, int(^uint(0) >> 1)} {
		t.Run(fmt.Sprint(port), func(t *testing.T) {
			root, fixture := bundledPGTestRoot(t)
			t.Setenv("TMPDIR", root)
			dsn, stop, err := startBundledPostgres(config.Postgres{DataDir: filepath.Join(root, "data"), Port: port})
			if err == nil || dsn != "" || stop != nil || !strings.Contains(err.Error(), "port") {
				t.Fatalf("invalid port result: %v", err)
			}
			entries, err := fs.ReadDir(fixture.FS(), ".")
			if err != nil || len(entries) != 0 {
				t.Fatalf("invalid port acquired resources: %v, %v", entries, err)
			}
		})
	}
}

// A precreated cache ancestor cannot redirect authenticated publication into
// another directory, even when its final identity child would look private.
func TestBundledPostgresRejectsUnsafeCacheAncestorBeforeAcquisition(t *testing.T) {
	for _, kind := range []string{"prefix-link", "identity-link", "writable-prefix", "nonsticky-anchor"} {
		t.Run(kind, func(t *testing.T) {
			root, fixture := bundledPGTestRoot(t)
			outside, sentinel := bundledPGTestRoot(t)
			t.Setenv("TMPDIR", root)
			identity, err := bundledPGArchiveIdentity()
			if err != nil {
				t.Fatal(err)
			}
			child := identity.OS + "-" + identity.Arch + "-" + string(identity.Version) + "-" + identity.SHA256
			switch kind {
			case "prefix-link":
				err = fixture.Symlink(outside, "trstctl-pg-archives")
			case "identity-link":
				err = fixture.Mkdir("trstctl-pg-archives", 0700)
				if err == nil {
					err = fixture.Symlink(outside, filepath.Join("trstctl-pg-archives", child))
				}
			case "writable-prefix":
				err = fixture.Mkdir("trstctl-pg-archives", 0700)
				if err == nil {
					err = fixture.Chmod("trstctl-pg-archives", 0777)
				}
			case "nonsticky-anchor":
				err = fixture.Chmod(".", 0777)
			}
			if err != nil {
				t.Fatal(err)
			}
			// If the cache guard regresses, an inert legacy archive prevents this
			// negative control from downloading or executing PostgreSQL.
			if err := fixture.Mkdir("trstctl-pg-bin", 0700); err != nil {
				t.Fatal(err)
			}
			archive := filepath.Join("trstctl-pg-bin", filepath.Base(bundledPGCacheArchive(root)))
			if err := fixture.WriteFile(archive, []byte("inert mismatched archive"), 0600); err != nil {
				t.Fatal(err)
			}
			before := bundledPGTestTopology(t, fixture)
			want := "postgres cache child must be an owned directory without links or shared write access"
			if kind == "nonsticky-anchor" {
				want = "postgres cache anchor must be private or a trusted sticky temporary directory"
			}
			dsn, stop, err := startBundledPostgres(config.Postgres{DataDir: filepath.Join(root, "data"), Port: 5432})
			if err == nil || dsn != "" || stop != nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("unsafe cache accepted: %v", err)
			}
			if after := bundledPGTestTopology(t, fixture); before != after {
				t.Fatalf("cache rejection created resources: before=%q after=%q", before, after)
			}
			entries, err := fs.ReadDir(sentinel.FS(), ".")
			if err != nil || len(entries) != 0 {
				t.Fatalf("outside sentinel changed: %v, %v", entries, err)
			}
		})
	}
}

func bundledPGTestTopology(t *testing.T, root *os.Root) string {
	t.Helper()
	var names []string
	if err := fs.WalkDir(root.FS(), ".", func(name string, _ fs.DirEntry, err error) error {
		if err == nil {
			names = append(names, name)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return strings.Join(names, "\n")
}

func TestBundledPostgresExplainsUserBeforeFetchingArchive(t *testing.T) {
	err := checkBundledPostgresUser(0)
	if err == nil || !strings.Contains(err.Error(), "non-root user") || !strings.Contains(err.Error(), "TRSTCTL_POSTGRES_MODE=external") {
		t.Fatalf("root needs an actionable startup error: %v", err)
	}
	if err := checkBundledPostgresUser(1000); err != nil {
		t.Fatalf("ordinary service user: %v", err)
	}
}
