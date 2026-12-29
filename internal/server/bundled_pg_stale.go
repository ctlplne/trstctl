// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/events"
)

// errBundledInUse is the refusal of a second owner of the bundled database.
var errBundledInUse = errors.New("another trstctl uses this bundled database now: the running server, a command on this host or an offline backup. Stop it, or wait until it has finished")

// recordedPostmaster is what a data directory's postmaster.pid says about the
// server that owns it. PostgreSQL writes the file itself: the process ID, the
// absolute data directory, the start time, the port and the socket directory,
// one per line.
type recordedPostmaster struct {
	pid       int
	dataDir   string
	port      string
	socketDir string
}

// parsePostmasterPID reads the lines of a postmaster.pid file this package
// needs. Anything that does not look like a PostgreSQL pid file is refused.
func parsePostmasterPID(raw []byte) (recordedPostmaster, error) {
	lines := strings.Split(string(raw), "\n")
	if len(lines) < 5 {
		return recordedPostmaster{}, errors.New("postmaster.pid is too short")
	}
	pid, err := strconv.Atoi(strings.TrimSpace(lines[0]))
	if err != nil || pid <= 1 {
		return recordedPostmaster{}, errors.New("postmaster.pid has no valid process ID")
	}
	return recordedPostmaster{
		pid:       pid,
		dataDir:   strings.TrimSpace(lines[1]),
		port:      strings.TrimSpace(lines[3]),
		socketDir: strings.TrimSpace(lines[4]),
	}, nil
}

// sameDirectory reports whether a and b name the same directory, comparing
// resolved absolute paths so a relative -D and a symlinked temp root agree.
func sameDirectory(a, b string) bool {
	canonical := func(p string) (string, bool) {
		abs, err := filepath.Abs(p)
		if err != nil {
			return "", false
		}
		if resolved, err := filepath.EvalSymlinks(abs); err == nil {
			abs = resolved
		}
		return abs, true
	}
	ca, okA := canonical(a)
	cb, okB := canonical(b)
	return okA && okB && ca == cb
}

// livePostmaster finds the PostgreSQL that runs THIS data directory now; its pid
// is zero when none does. It answers only when all of these hold: the directory's
// own postmaster.pid names it, that file records this exact data directory, the
// process is alive, and the live server answering on the recorded private
// socket reports this exact data directory as its own. Process IDs get reused,
// so the pid file alone never identifies a server, and a process is never
// chosen by name. A postmaster that cannot be proven to be this directory's is
// left alone and reported.
func livePostmaster(dataPath string) (recordedPostmaster, error) {
	none := recordedPostmaster{}
	pidPath := filepath.Join(dataPath, "postmaster.pid")
	root, err := os.OpenRoot(dataPath)
	if errors.Is(err, os.ErrNotExist) {
		return none, nil
	}
	if err != nil {
		return none, fmt.Errorf("bundled postgres: open %s: %w", dataPath, err)
	}
	raw, err := root.ReadFile("postmaster.pid")
	_ = root.Close()
	if errors.Is(err, os.ErrNotExist) {
		return none, nil
	}
	if err != nil {
		return none, fmt.Errorf("bundled postgres: read %s: %w", pidPath, err)
	}
	owner, err := parsePostmasterPID(raw)
	if err != nil {
		return none, fmt.Errorf("bundled postgres: %s: %w", pidPath, err)
	}
	if !processAlive(owner.pid) {
		// PostgreSQL itself recovers from a pid file whose process is gone.
		return none, nil
	}
	if !sameDirectory(owner.dataDir, dataPath) {
		return none, fmt.Errorf("bundled postgres: %s names process %d for data directory %q, not this one; not signalling it", pidPath, owner.pid, owner.dataDir)
	}
	reported, err := postmasterDataDirectory(owner)
	if err != nil {
		return none, fmt.Errorf("bundled postgres: process %d is recorded as running this data directory but could not be verified through its private socket (%v); stop it yourself (kill -INT %d) and start again", owner.pid, err, owner.pid)
	}
	if !sameDirectory(reported, dataPath) {
		return none, fmt.Errorf("bundled postgres: process %d serves data directory %q, not %q; not signalling it", owner.pid, reported, dataPath)
	}
	return owner, nil
}

// runningBundledPostgres is the connection to the bundled database that a control plane on this
// host runs now, or "" when none runs. A command that only reads uses it: it cannot start the
// database a second time.
func runningBundledPostgres(cfg config.Postgres) (string, error) {
	owner, err := livePostmaster(filepath.Join(bundledDataDir(cfg), "db"))
	if err != nil || owner.pid == 0 {
		return "", err
	}
	return bundledPGAddress(owner.socketDir, owner.port), nil
}

// refuseBesideRunningServer stops a start in the directory of a running server before it touches
// the bundled database. Release 0.7.5 and earlier take no lock on the database, only on the
// embedded event store, which a server opens after it.
func refuseBesideRunningServer(nats config.NATS) error {
	if nats.Mode != config.NATSEmbedded {
		return nil
	}
	root, err := os.OpenRoot(nats.StoreDir)
	if err != nil {
		return nil // no event store yet; opening it reports every other fault
	}
	defer func() { _ = root.Close() }()
	lease, err := events.LockIdleEmbeddedStore(root)
	if errors.Is(err, events.ErrEmbeddedStoreInUse) {
		return fmt.Errorf("%s: %w", nats.StoreDir, errBundledInUse)
	}
	if err == nil {
		_ = lease.Close()
	}
	return nil
}

// stopStalePostmaster stops the PostgreSQL that a crashed run left behind on this data
// directory, so that the next start does not fail with "another postmaster running". The
// caller holds the directory (lockBundledDirectory), so its owner is gone.
func stopStalePostmaster(dataPath string, wait time.Duration) error {
	owner, err := livePostmaster(dataPath)
	if err != nil || owner.pid == 0 {
		return err
	}
	// SIGINT is PostgreSQL's fast shutdown: sessions are ended and the cluster
	// is checkpointed before the postmaster exits.
	if err := interruptProcess(owner.pid); err != nil {
		return fmt.Errorf("bundled postgres: stop previous postmaster %d: %w", owner.pid, err)
	}
	deadline := time.Now().Add(wait)
	for processAlive(owner.pid) {
		if time.Now().After(deadline) {
			return fmt.Errorf("bundled postgres: previous postmaster %d did not stop within %s", owner.pid, wait)
		}
		time.Sleep(100 * time.Millisecond)
	}
	return nil
}

// postmasterDataDirectory asks the server listening on the pid file's private
// socket which data directory it runs. The bundled server authenticates the OS
// user through peer authentication only, so this needs no secret.
func postmasterDataDirectory(owner recordedPostmaster) (string, error) {
	if owner.socketDir == "" || owner.port == "" || bytes.ContainsAny([]byte(owner.socketDir), "\x00") {
		return "", errors.New("pid file records no private socket")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := pgx.Connect(ctx, bundledPGAddress(owner.socketDir, owner.port))
	if err != nil {
		return "", err
	}
	defer func() { _ = conn.Close(context.Background()) }()
	var dir string
	if err := conn.QueryRow(ctx, `SELECT current_setting('data_directory')`).Scan(&dir); err != nil {
		return "", err
	}
	return dir, nil
}

// bundledPGAddress is the connection string of a bundled server's private socket.
func bundledPGAddress(socketDir, port string) string {
	query := url.Values{"host": {socketDir}, "port": {port}, "sslmode": {"disable"}}
	return (&url.URL{Scheme: "postgres", User: url.User("postgres"), Path: "/postgres", RawQuery: query.Encode()}).String()
}
