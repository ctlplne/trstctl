// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	embeddedpostgres "trstctl.com/trstctl/third_party/embedded-postgres"

	"trstctl.com/trstctl/internal/config"
)

// defaultBundledPGPort is the private Unix socket number the bundled evaluation
// Postgres uses when none is configured. It never opens a TCP listener.
// Production runs TRSTCTL_POSTGRES_MODE=external.
const defaultBundledPGPort = 5432

// bundledPGStartTimeout is how long a start waits for PostgreSQL. A first start on a slow disk,
// or one that recovers after a crash, takes minutes on a busy host. A server that fails ends the
// wait at once.
const bundledPGStartTimeout = 5 * time.Minute

// PostgreSQL checks the effective user before it will initialize a cluster.
func checkBundledPostgresUser(euid int) error {
	if euid == 0 {
		return errors.New("bundled PostgreSQL cannot run as root: start trstctl as a non-root user in a writable directory owned by that user, or use TRSTCTL_POSTGRES_MODE=external with TRSTCTL_POSTGRES_DSN")
	}
	return nil
}

// bundledPort returns the configured bundled Postgres port, or the default.
func bundledPort(cfg config.Postgres) int {
	if cfg.Port > 0 {
		return cfg.Port
	}
	return defaultBundledPGPort
}

// startBundledPostgres delivers the PRD "bundled single-node Postgres for eval"
// (R4.5): it starts a managed PostgreSQL using the pinned binary the
// supply-chain manifest records (bundledPGVersion = 16.16.0, see
// deploy/supply-chain/embedded-postgres.json), and returns a private Unix-socket
// DSN plus a stop function. OS peer authentication limits the bootstrap role to
// the service account. Tenant transactions use the non-superuser trstctl_app
// role under row-level security (AN-1).
//
// Evaluation data persists under cfg.DataDir/db. The exact platform/version
// archive must match a committed pin before it is extracted or any executable is
// invoked. Every start derives a fresh private binary tree; existing extracted
// caches are neither trusted nor deleted.
func startBundledPostgres(cfg config.Postgres) (dsn string, stop func() error, err error) {
	dsn, _, stop, err = startBundledPostgresWith(cfg, nil)
	return dsn, stop, err
}

// startBundledPostgresWith is startBundledPostgres with extra server start
// parameters, and it also reports the directory holding the verified binaries
// so a repository proof can run the pinned server's own pg_ctl. The verified
// runtime chooses that directory itself (a private temporary tree); nothing
// outside it is trusted for binaries.
func startBundledPostgresWith(cfg config.Postgres, extraParams map[string]string) (dsn, binariesPath string, stop func() error, err error) {
	return startBundledPostgresForCache(cfg, extraParams, bundledPGCacheRoot(), false)
}

func bundledDataDir(cfg config.Postgres) string {
	if cfg.DataDir == "" {
		return "data/postgres"
	}
	return cfg.DataDir
}

func startBundledPostgresForCache(cfg config.Postgres, extraParams map[string]string, cacheRoot string, offline bool) (dsn, binariesPath string, stop func() error, err error) {
	if cfg.Port < 0 || cfg.Port > 65535 {
		return "", "", nil, fmt.Errorf("bundled postgres: port must be between 1 and 65535, or zero for the default")
	}
	dataDir := bundledDataDir(cfg)
	port := bundledPort(cfg)

	identity, err := bundledPGArchiveIdentity()
	if err != nil {
		return "", "", nil, err
	}

	legacyArchive := bundledPGCacheArchive(bundledPGArchiveDir(cacheRoot))
	cacheChild := bundledPGCacheChild(identity)
	cache, err := openBundledPGCache(cacheRoot, cacheChild, !offline)
	if err != nil {
		return "", "", nil, err
	}
	defer func() {
		if closeErr := cache.Close(); closeErr != nil {
			err = errors.Join(err, closeErr)
			if stop != nil {
				err = errors.Join(err, stop())
				dsn, binariesPath, stop = "", "", nil
			}
		}
	}()
	lease, err := lockBundledDirectory(dataDir, false)
	if err != nil {
		return "", "", nil, err
	}
	defer func() {
		if stop == nil {
			_ = lease.Close()
		}
	}()
	cachePath := cache.Path()
	// A random 0700 socket directory and peer mapping replace the public
	// postgres/postgres TCP login. This is installed before any database start,
	// including the first restart of an existing bundled cluster.
	socketDir, err := bundledPGSocketDirectory()
	if err != nil {
		return "", "", nil, err
	}
	removeSocket := true
	defer func() {
		if removeSocket {
			_ = os.RemoveAll(socketDir)
		}
	}()
	params := map[string]string{
		"listen_addresses": "", "unix_socket_directories": socketDir,
		"hba_file":   filepath.Join(socketDir, "pg_hba.conf"),
		"ident_file": filepath.Join(socketDir, "pg_ident.conf"),
	}
	for key, value := range extraParams {
		switch key {
		case "listen_addresses":
			// The connector's local TLS-readback test needs a TCP handshake.
			// pg_hba has no host entry, so that listener authenticates nobody.
			if value != "127.0.0.1" {
				return "", "", nil, errors.New("bundled postgres: optional TCP readback may listen on loopback only")
			}
		case "unix_socket_directories", "hba_file", "ident_file":
			return "", "", nil, fmt.Errorf("bundled postgres: %s is reserved for peer-only authentication", key)
		}
		params[key] = value
	}
	dbConfig := embeddedpostgres.DefaultConfig().
		Version(embeddedpostgres.PostgresVersion(bundledPGVersion)).
		Port(uint32(port)). // #nosec G115 -- cfg.Port is checked above and the zero default is 5432 (CWE-190)
		ConnectionHost(socketDir).
		DataPath(filepath.Join(dataDir, "db")).
		// A new cluster is UTF-8 with byte-order collation whatever locale
		// the service manager provides. Existing clusters keep theirs.
		Locale("C").
		Encoding("UTF8").
		CachePath(cachePath).
		ArchiveSourcePath(legacyArchive).
		StartParameters(params).
		Logger(io.Discard).
		StartTimeout(bundledPGStartTimeout)
	if offline {
		sources, here := bundledPGPreflightSources(cacheChild)
		if offline = here; here {
			dbConfig = dbConfig.OfflineArchiveSources(sources...)
		} else {
			slog.Info("PostgreSQL is not on this computer yet; downloading it and checking it against the digest that this release pins", "version", bundledPGVersion)
		}
	}
	db, err := embeddedpostgres.NewVerifiedDatabase(dbConfig, identity)
	if err != nil {
		return "", "", nil, err
	}
	archivePath := bundledPGCacheArchive(cachePath)
	verified, err := verifyArchiveFileAgainst(archivePath, identity.SHA256)
	if err != nil {
		return "", "", nil, err
	}
	if !verified {
		if err := db.AcquireArchive(); err != nil {
			if offline {
				return "", "", nil, fmt.Errorf("standalone: offline preflight: %w. Set TRSTCTL_BUNDLED_PG_ARCHIVE_DIR to the directory containing the pinned %s. No download was attempted", err, filepath.Base(legacyArchive))
			}
			return "", "", nil, acquireBundledPGError(err, legacyArchive)
		}
	}
	verified, err = verifyArchiveFileAgainst(archivePath, identity.SHA256)
	if err != nil {
		return "", "", nil, err
	}
	if !verified {
		return "", "", nil, fmt.Errorf("bundled postgres: archive absent after authenticated acquisition")
	}
	// A postmaster left running by an earlier run of this same data directory
	// (a crash, a SIGKILL, a host reboot that kept the volume) would make every
	// later start fail with "another postmaster running". Stop that one, and
	// only that one, before starting.
	if err := stopStalePostmaster(filepath.Join(dataDir, "db"), 60*time.Second); err != nil {
		return "", "", nil, err
	}
	// Start independently hashes its opened bytes and extracts a fresh tree, so
	// these wrapper checks never grant trust to a later pathname reopen.
	if err := db.Start(); err != nil {
		removeSocket = !db.StartOwnershipUncertain()
		return "", "", nil, fmt.Errorf("start bundled postgres on port %d: %w", port, err)
	}
	dsn = bundledPGAddress(socketDir, strconv.Itoa(port))
	// Password login is disabled before the datastore is returned. Existing
	// clusters may still carry the library-default password, but the peer-only
	// HBA is already active when that cluster starts for upgrade.
	if err := disableBundledPGPassword(dsn); err != nil {
		stopErr := db.Stop()
		if stopErr != nil {
			removeSocket = false
		}
		return "", "", nil, errors.Join(err, stopErr)
	}
	removeSocket = false
	return dsn, db.BinariesPath(), func() error {
		defer func() { _ = lease.Close() }()
		if err := db.Stop(); err != nil && postmasterMayRun(filepath.Join(dataDir, "db")) {
			return err
		}
		return os.RemoveAll(socketDir)
	}, nil
}

func bundledPGCacheChild(identity embeddedpostgres.ArchiveIdentity) string {
	return identity.OS + "-" + identity.Arch + "-" + string(identity.Version) + "-" + identity.SHA256
}

// openBundledPGCache opens the private cache of the archive under root. orPrivate allows the
// folder of the user when the default root cannot hold it.
func openBundledPGCache(root, child string, orPrivate bool) (*embeddedpostgres.VerifiedCache, error) {
	cache, err := embeddedpostgres.OpenVerifiedCache(root, "trstctl-pg-archives", child)
	if orPrivate && errors.Is(err, embeddedpostgres.ErrCacheForeignOwner) && os.Getenv("TRSTCTL_BUNDLED_PG_CACHE_ROOT") == "" {
		// The default root is the shared temporary directory, where another
		// local user can create the fixed cache name first. The guard refuses
		// that directory; a private per-user root is used instead of failing
		// every start.
		if private, privateErr := bundledPGPrivateCacheRoot(); privateErr == nil {
			root = private
			cache, err = embeddedpostgres.OpenVerifiedCache(root, "trstctl-pg-archives", child)
		}
	}
	if err != nil {
		return nil, fmt.Errorf("open bundled PostgreSQL cache at %q: %w. Set TRSTCTL_BUNDLED_PG_CACHE_ROOT to an existing writable directory owned by the service account, with mode 0700", root, err)
	}
	return cache, nil
}

// fetchBundledPostgres puts the pinned archive into the cache, unless it is there, so that the
// start after it needs no network.
func fetchBundledPostgres() (err error) {
	identity, err := bundledPGArchiveIdentity()
	if err != nil {
		return err
	}
	root := bundledPGCacheRoot()
	cache, err := openBundledPGCache(root, bundledPGCacheChild(identity), true)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, cache.Close()) }()
	legacyArchive := bundledPGCacheArchive(bundledPGArchiveDir(root))
	db, err := embeddedpostgres.NewVerifiedDatabase(embeddedpostgres.DefaultConfig().
		Version(embeddedpostgres.PostgresVersion(bundledPGVersion)).
		CachePath(cache.Path()).ArchiveSourcePath(legacyArchive), identity)
	if err != nil {
		return err
	}
	if err := db.AcquireArchive(); err != nil {
		return acquireBundledPGError(err, legacyArchive)
	}
	return nil
}

func acquireBundledPGError(err error, archive string) error {
	return fmt.Errorf("acquire bundled PostgreSQL: %w (for an offline install, place the pinned %s in a readable directory and set TRSTCTL_BUNDLED_PG_ARCHIVE_DIR to that directory)", err, filepath.Base(archive))
}

// postmasterMayRun says whether a PostgreSQL still runs on the data directory, or whether that
// cannot be told. A service manager or Ctrl-C signals every process of the group, so the server
// can have stopped on its own before it is asked to: that is a clean stop.
func postmasterMayRun(dataPath string) bool {
	owner, err := livePostmaster(dataPath)
	return err != nil || owner.pid != 0
}

func bundledPGSocketDirectory() (string, error) {
	account, err := user.Current()
	if err != nil || account.Username == "" {
		return "", errors.New("bundled postgres: peer authentication needs a named OS user")
	}
	for _, ch := range account.Username {
		if ch != '_' && ch != '-' && ch != '.' && (ch < 'a' || ch > 'z') && (ch < 'A' || ch > 'Z') && (ch < '0' || ch > '9') {
			return "", errors.New("bundled postgres: OS username cannot be represented in the peer map")
		}
	}
	dir, err := privateSocketDirectory("trstctl-pg-socket-", ".s.PGSQL.65535")
	if err != nil {
		return "", err
	}
	if strings.ContainsAny(dir, "\"\\\r\n") {
		_ = os.RemoveAll(dir)
		return "", errors.New("bundled postgres: temporary socket path cannot be quoted safely")
	}
	for name, contents := range map[string]string{
		"pg_hba.conf":   "local all postgres peer map=trstctl_bundled\n",
		"pg_ident.conf": "trstctl_bundled " + account.Username + " postgres\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(contents), 0o600); err != nil { // #nosec G304 -- fixed files in the owned private socket directory (CWE-22)
			_ = os.RemoveAll(dir)
			return "", err
		}
	}
	return dir, nil
}

func disableBundledPGPassword(dsn string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		return fmt.Errorf("bundled postgres: connect through private peer socket: %w", err)
	}
	defer func() { _ = conn.Close(context.Background()) }()
	if _, err := conn.Exec(ctx, `ALTER ROLE postgres PASSWORD NULL`); err != nil {
		return fmt.Errorf("bundled postgres: disable superuser password login: %w", err)
	}
	return nil
}

// An operator may place the verified, executable archive cache on a dedicated
// private filesystem. OpenVerifiedCache validates ownership, mode, and every
// child before acquisition; selecting a root never bypasses that guard.
func bundledPGCacheRoot() string {
	if root := os.Getenv("TRSTCTL_BUNDLED_PG_CACHE_ROOT"); root != "" {
		return root
	}
	return os.TempDir()
}

// bundledPGPrivateCacheRoot is the per-user fallback for the archive cache:
// trstctl under the user's cache directory, created private.
func bundledPGPrivateCacheRoot() (string, error) {
	base, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	root := filepath.Join(base, "trstctl")
	if err := os.MkdirAll(root, 0o700); err != nil {
		return "", err
	}
	return root, nil
}

// bundledPGArchiveDir is where an existing archive is looked for before any
// download: TRSTCTL_BUNDLED_PG_ARCHIVE_DIR, or trstctl-pg-bin under the cache
// root. The archive there is read, authenticated against the committed
// SHA-256 and copied into the verified cache; nothing in the directory is
// trusted, so it may be a read-only mount another user owns (CI-L47: the DoD
// runner offers the host's cached archive this way instead of every census
// shard downloading it).
func bundledPGArchiveDir(cacheRoot string) string {
	if dir := os.Getenv("TRSTCTL_BUNDLED_PG_ARCHIVE_DIR"); dir != "" {
		return dir
	}
	return filepath.Join(cacheRoot, "trstctl-pg-bin")
}

// bundledPGPreflightSources lists where a check on a private copy takes the archive from. It is
// not here when no archive is on this computer, as after a release that kept none: the check
// then gets it as the first start of the service does. Whoever names a folder for the archive
// wants no download.
func bundledPGPreflightSources(child string) (sources []string, here bool) {
	sources = bundledPGOfflineSources(child)
	return sources, os.Getenv("TRSTCTL_BUNDLED_PG_ARCHIVE_DIR") != "" || slices.ContainsFunc(sources, func(file string) bool {
		_, err := os.Lstat(file)
		return !errors.Is(err, os.ErrNotExist)
	})
}

// A direct binary launch can store PostgreSQL outside the backed-up home.
// These files are read-only inputs on a private restore's cache miss. Never
// create a cache or run a binary in the original installation during preflight.
func bundledPGOfflineSources(child string) []string {
	if dir := os.Getenv("TRSTCTL_BUNDLED_PG_ARCHIVE_DIR"); dir != "" {
		return []string{bundledPGCacheArchive(dir)}
	}
	root := bundledPGCacheRoot()
	cached := func(base string) string {
		return bundledPGCacheArchive(filepath.Join(base, "trstctl-pg-archives", child))
	}
	files := []string{cached(root)}
	if os.Getenv("TRSTCTL_BUNDLED_PG_CACHE_ROOT") == "" {
		if base, err := os.UserCacheDir(); err == nil {
			files = append(files, cached(filepath.Join(base, "trstctl")))
		}
	}
	return append(files, bundledPGCacheArchive(bundledPGArchiveDir(root)))
}

func bundledPGSupportedPlatform() bool {
	return embeddedpostgres.SupportsVerifiedPlatform(runtime.GOOS, runtime.GOARCH)
}

// bundledPGArchiveIdentity is the served trust authority. Empty or unsupported
// pins are errors, never a request to fall back to the legacy fixture loader.
func bundledPGArchiveIdentity() (embeddedpostgres.ArchiveIdentity, error) {
	if !bundledPGSupportedPlatform() {
		return embeddedpostgres.ArchiveIdentity{}, fmt.Errorf("bundled postgres: unsupported pinned runtime %s/%s", runtime.GOOS, runtime.GOARCH)
	}
	arch := archiveArch()
	digest, ok := bundledPGTxzSHA256[runtime.GOOS+"-"+arch]
	if !ok {
		return embeddedpostgres.ArchiveIdentity{}, fmt.Errorf("bundled postgres: no committed provenance pin for %s/%s", runtime.GOOS, arch)
	}
	return embeddedpostgres.ArchiveIdentity{OS: runtime.GOOS, Arch: arch, Version: embeddedpostgres.PostgresVersion(bundledPGVersion), SHA256: digest}, nil
}

// privateSocketDirectory keeps TMPDIR when the complete socket name fits.
// Leave room for the trailing NUL in sockaddr_un.sun_path on macOS (104
// bytes) and Linux (108). The caller supplies the longest possible filename.
// Only transient sockets and their peer configuration use the short parent.
func privateSocketDirectory(prefix, name string) (string, error) {
	dir, err := os.MkdirTemp("", prefix)
	if err != nil {
		return "", err
	}
	limit := 103
	if runtime.GOOS == "linux" {
		limit = 107
	}
	if runtime.GOOS == "windows" || len(filepath.Join(dir, name)) <= limit {
		return dir, nil
	}
	if err := os.Remove(dir); err != nil {
		return "", fmt.Errorf("remove unused socket directory: %w", err)
	}
	// The random 0700 child must be protected from replacement by other
	// accounts. Do not use a shared writable parent without the sticky bit.
	info, err := os.Stat("/tmp")
	if err != nil || !info.IsDir() || (info.Mode().Perm()&0o022 != 0 && info.Mode()&os.ModeSticky == 0) {
		return "", errors.New("temporary path exceeds the Unix socket limit and /tmp is unavailable or unsafe: set TMPDIR to a shorter private directory")
	}
	dir, err = os.MkdirTemp("/tmp", prefix)
	if err != nil {
		return "", fmt.Errorf("temporary path exceeds the Unix socket limit: set TMPDIR to a shorter private directory: %w", err)
	}
	return dir, nil
}
