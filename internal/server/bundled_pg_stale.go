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
)

// stalePostmaster is what a data directory's postmaster.pid says about the
// server that owns it. PostgreSQL writes the file itself: the process ID, the
// absolute data directory, the start time, the port and the socket directory,
// one per line.
type stalePostmaster struct {
	pid       int
	dataDir   string
	port      string
	socketDir string
}

// parsePostmasterPID reads the lines of a postmaster.pid file this package
// needs. Anything that does not look like a PostgreSQL pid file is refused.
func parsePostmasterPID(raw []byte) (stalePostmaster, error) {
	lines := strings.Split(string(raw), "\n")
	if len(lines) < 5 {
		return stalePostmaster{}, errors.New("postmaster.pid is too short")
	}
	pid, err := strconv.Atoi(strings.TrimSpace(lines[0]))
	if err != nil || pid <= 1 {
		return stalePostmaster{}, errors.New("postmaster.pid has no valid process ID")
	}
	return stalePostmaster{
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

// stopStalePostmaster stops a PostgreSQL left running by an earlier run of THIS
// data directory so the next start does not fail with "another postmaster
// running". It signals a process only when all of these hold: the directory's
// own postmaster.pid names it, that file records this exact data directory, the
// process is alive, and the live server answering on the recorded private
// socket reports this exact data directory as its own. Process IDs get reused,
// so the pid file alone never authorizes a signal, and a process is never
// chosen by name. A postmaster that cannot be proven to be this directory's is
// left alone and reported.
func stopStalePostmaster(dataPath string, wait time.Duration) error {
	pidPath := filepath.Join(dataPath, "postmaster.pid")
	root, err := os.OpenRoot(dataPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("bundled postgres: open %s: %w", dataPath, err)
	}
	raw, err := root.ReadFile("postmaster.pid")
	_ = root.Close()
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("bundled postgres: read %s: %w", pidPath, err)
	}
	owner, err := parsePostmasterPID(raw)
	if err != nil {
		return fmt.Errorf("bundled postgres: %s: %w", pidPath, err)
	}
	if !processAlive(owner.pid) {
		// PostgreSQL itself recovers from a pid file whose process is gone.
		return nil
	}
	if !sameDirectory(owner.dataDir, dataPath) {
		return fmt.Errorf("bundled postgres: %s names process %d for data directory %q, not this one; not signalling it", pidPath, owner.pid, owner.dataDir)
	}
	reported, err := postmasterDataDirectory(owner)
	if err != nil {
		return fmt.Errorf("bundled postgres: process %d is recorded as running this data directory but could not be verified through its private socket (%v); stop it yourself (kill -INT %d) and start again", owner.pid, err, owner.pid)
	}
	if !sameDirectory(reported, dataPath) {
		return fmt.Errorf("bundled postgres: process %d serves data directory %q, not %q; not signalling it", owner.pid, reported, dataPath)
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
func postmasterDataDirectory(owner stalePostmaster) (string, error) {
	if owner.socketDir == "" || owner.port == "" || bytes.ContainsAny([]byte(owner.socketDir), "\x00") {
		return "", errors.New("pid file records no private socket")
	}
	query := url.Values{"host": {owner.socketDir}, "port": {owner.port}, "sslmode": {"disable"}}
	dsn := (&url.URL{Scheme: "postgres", User: url.User("postgres"), Path: "/postgres", RawQuery: query.Encode()}).String()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := pgx.Connect(ctx, dsn)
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
