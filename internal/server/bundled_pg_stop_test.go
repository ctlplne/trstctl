// SPDX-License-Identifier: BUSL-1.1
//go:build unix

package server

import (
	"bufio"
	"context"
	"errors"
	"log/slog"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/events"
)

func TestParsePostmasterPID(t *testing.T) {
	got, err := parsePostmasterPID([]byte("4242\n/data/db\n1796612256\n15432\n/tmp/sock\n\n  1234 5678\nready\n"))
	if err != nil || got.pid != 4242 || got.dataDir != "/data/db" || got.port != "15432" || got.socketDir != "/tmp/sock" {
		t.Fatalf("parsePostmasterPID = %+v, %v", got, err)
	}
	for _, bad := range []string{"", "x\n/d\n1\n5\n/s\n", "1\n/d\n1\n5\n/s\n", "-4\n/d\n1\n5\n/s\n", "42\n/d\n"} {
		if _, err := parsePostmasterPID([]byte(bad)); err == nil {
			t.Fatalf("accepted malformed pid file %q", bad)
		}
	}
}

// A pid file naming a live process is never enough to signal it: this test
// process is alive, and a pid file that names it for another directory (or for
// this one, with nothing PostgreSQL behind the socket) must be refused with this
// process left running.
func TestStopStalePostmasterNeverSignalsUnverifiedProcess(t *testing.T) {
	dir := t.TempDir()
	pidFile := filepath.Join(dir, "postmaster.pid")
	write := func(dataDir, socketDir string) {
		t.Helper()
		body := strconv.Itoa(os.Getpid()) + "\n" + dataDir + "\n1796612256\n15432\n" + socketDir + "\n\n"
		if err := os.WriteFile(pidFile, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := stopStalePostmaster(dir, time.Second); err != nil {
		t.Fatalf("no pid file must be fine: %v", err)
	}
	write(t.TempDir(), t.TempDir()) // another data directory
	if err := stopStalePostmaster(dir, time.Second); err == nil || !strings.Contains(err.Error(), "not this one") {
		t.Fatalf("pid file for another directory accepted: %v", err)
	}
	write(dir, t.TempDir()) // this directory, but nothing answers on the socket
	if err := stopStalePostmaster(dir, time.Second); err == nil || !strings.Contains(err.Error(), "could not be verified") {
		t.Fatalf("unverifiable postmaster accepted: %v", err)
	}
	// Reaching this line means neither call interrupted this process.
	body := "2147483646\n" + dir + "\n1\n15432\n" + t.TempDir() + "\n"
	if err := os.WriteFile(pidFile, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := stopStalePostmaster(dir, time.Second); err != nil {
		t.Fatalf("a pid file whose process is gone is PostgreSQL's own to recover: %v", err)
	}
}

func postmasterPIDOf(t *testing.T, dataDir string) int {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dataDir, "db", "postmaster.pid")) // #nosec G304 -- the pid file of the scratch data directory this test created (CWE-22)
	if err != nil {
		return 0
	}
	owner, err := parsePostmasterPID(raw)
	if err != nil {
		t.Fatal(err)
	}
	return owner.pid
}

const shutdownHelperEnv = "TRSTCTL_TEST_BUNDLED_SHUTDOWN_HELPER"

// The helper is the operator's process in miniature: bundled PostgreSQL and the
// embedded event store (the same two things trstctl starts), a signal context
// like cmd/trstctl's, and a deferred stop on the way out.
func TestBundledShutdownHelperProcess(t *testing.T) {
	root := os.Getenv(shutdownHelperEnv)
	if root == "" {
		t.Skip("helper process for TestSIGTERMStopsBundledPostgres")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	port, err := strconv.Atoi(os.Getenv(shutdownHelperEnv + "_PORT"))
	if err != nil {
		t.Fatal(err)
	}
	_, stopPG, err := startBundledPostgres(config.Postgres{Mode: config.PostgresBundled, DataDir: filepath.Join(root, "pg"), Port: port})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := stopPG(); err != nil {
			t.Errorf("stop bundled postgres: %v", err)
		}
	}()
	log, err := events.Open(ctx, config.NATS{Mode: config.NATSEmbedded, StoreDir: filepath.Join(root, "nats")})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = log.Close() }()
	_, _ = os.Stdout.WriteString("READY\n")
	<-ctx.Done()
}

// startShutdownHelper starts that process and waits until it is ready.
func startShutdownHelper(t *testing.T, root string, port int) (*exec.Cmd, <-chan error) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestBundledShutdownHelperProcess$", "-test.timeout=5m") // #nosec G204,G702 -- re-executes this test binary with fixed arguments (CWE-78)
	cmd.Env = append(os.Environ(), shutdownHelperEnv+"="+root, shutdownHelperEnv+"_PORT="+strconv.Itoa(port))
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		if pid := postmasterPIDOf(t, filepath.Join(root, "pg")); pid != 0 && processAlive(pid) {
			_ = interruptProcess(pid)
		}
	})
	ready := make(chan bool, 1)
	go func() {
		sc := bufio.NewScanner(out)
		for sc.Scan() {
			if strings.TrimSpace(sc.Text()) == "READY" {
				ready <- true
				return
			}
		}
		ready <- false
	}()
	select {
	case ok := <-ready:
		if !ok {
			t.Fatal("helper exited before it was ready")
		}
	case <-time.After(4 * time.Minute):
		t.Fatal("helper never became ready")
	}
	return cmd, exited
}

// removePostmasterFiles removes the private socket and binaries of a server whose owner was
// killed, when the test ends.
func removePostmasterFiles(t *testing.T, dataDir string) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dataDir, "db", "postmaster.pid")) // #nosec G304 -- the pid file of the scratch data directory this test created (CWE-22)
	if err != nil {
		t.Fatal(err)
	}
	owner, err := parsePostmasterPID(raw)
	if err != nil {
		t.Fatal(err)
	}
	command, err := exec.Command("ps", "-o", "command=", "-p", strconv.Itoa(owner.pid)).Output() // #nosec G204 -- a fixed program and a number (CWE-78)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.RemoveAll(owner.socketDir) // #nosec G703 -- the private folder of the server that this test started (CWE-22)
		for dir := strings.Fields(string(command))[0]; len(dir) > 1; dir = filepath.Dir(dir) {
			if strings.HasPrefix(filepath.Base(dir), "trstctl-pg-verified-") {
				_ = os.RemoveAll(dir)
				return
			}
		}
	})
}

// A postmaster that outlived its owner (killed, crashed, host restart) must not
// make the next start of the same data directory fail.
func TestBundledPostgresRecoversPostmasterLeftByEarlierRun(t *testing.T) {
	if testing.Short() {
		t.Skip("starts an embedded PostgreSQL; skipped in -short")
	}
	root := t.TempDir()
	port := freeTCPPort(t)
	owner, exited := startShutdownHelper(t, root, port)
	dataDir := filepath.Join(root, "pg")
	removePostmasterFiles(t, dataDir)
	orphan := postmasterPIDOf(t, dataDir)
	if err := owner.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	<-exited
	if orphan == 0 || !processAlive(orphan) {
		t.Fatalf("no postmaster outlived its owner (pid %d)", orphan)
	}
	_, stop, err := startBundledPostgres(config.Postgres{Mode: config.PostgresBundled, DataDir: dataDir, Port: port})
	if err != nil {
		t.Fatalf("the next start of the same data directory failed instead of recovering: %v", err)
	}
	if processAlive(orphan) {
		t.Errorf("previous postmaster %d still running after the next start", orphan)
	}
	current := postmasterPIDOf(t, dataDir)
	if current == 0 || current == orphan || !processAlive(current) {
		t.Errorf("new postmaster not running (pid %d, previous %d)", current, orphan)
	}
	if err := stop(); err != nil {
		t.Fatalf("stop: %v", err)
	}
	if processAlive(current) || postmasterPIDOf(t, dataDir) != 0 {
		t.Errorf("postmaster %d remains after stop", current)
	}
}

// While a control plane runs, another start in its directory is refused, and the command that
// prints the installation's ID asks the running database. Neither stops it.
func TestASecondStartLeavesTheRunningDatabaseAlone(t *testing.T) {
	if testing.Short() {
		t.Skip("starts an embedded PostgreSQL; skipped in -short")
	}
	ctx := t.Context()
	cfg := config.Default()
	cfg.Postgres.Mode, cfg.Postgres.DataDir, cfg.Postgres.Port = config.PostgresBundled, filepath.Join(t.TempDir(), "pg"), freeTCPPort(t)
	cfg.Migrate.Auto = true
	st, stop, err := openMigratedStore(ctx, cfg, slog.New(slog.DiscardHandler), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		st.Close()
		if err := stop(); err != nil {
			t.Error(err)
		}
	})
	running := postmasterPIDOf(t, cfg.Postgres.DataDir)
	ids := map[string]bool{}
	for range 2 {
		id, err := RunLicenseInstallID(ctx, cfg)
		if err != nil || id == "" {
			t.Fatalf("installation ID = %q, %v", id, err)
		}
		ids[id] = true
	}
	if len(ids) != 1 {
		t.Fatalf("two answers for one installation: %v", ids)
	}
	if _, again, err := startBundledPostgres(cfg.Postgres); !errors.Is(err, errBundledInUse) {
		if err == nil {
			_ = again()
		}
		t.Fatalf("second start = %v, want the refusal %v", err, errBundledInUse)
	}
	if now := postmasterPIDOf(t, cfg.Postgres.DataDir); now != running || !processAlive(running) {
		t.Fatalf("the running database was stopped (pid %d, was %d)", now, running)
	}
	if _, err := st.SystemPool().Exec(ctx, `SELECT 1`); err != nil {
		t.Fatalf("the running control plane lost its database: %v", err)
	}
}

// Release 0.7.5 locks only its event store. A start beside it is refused by that lock, before the
// database is touched.
func TestAStartBesideAnOlderServerTouchesNoDatabase(t *testing.T) {
	cfg := config.Default()
	cfg.Postgres.Mode, cfg.Postgres.DataDir = config.PostgresBundled, filepath.Join(t.TempDir(), "pg")
	cfg.NATS.Mode, cfg.NATS.StoreDir = config.NATSEmbedded, filepath.Join(t.TempDir(), "nats")
	older, err := events.Open(t.Context(), config.NATS{Mode: config.NATSEmbedded, StoreDir: cfg.NATS.StoreDir})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = older.Close() })
	if _, _, err := openDatastore(cfg, slog.New(slog.DiscardHandler)); !errors.Is(err, errBundledInUse) {
		t.Fatalf("a start beside a running server = %v, want %v", err, errBundledInUse)
	}
	if _, err := os.Stat(cfg.Postgres.DataDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the refused start touched the database directory: %v", err)
	}
}

// TestSIGTERMStopsBundledPostgres stops a running bundled-datastore process the
// way an operator does (SIGTERM) and requires that no postmaster for its data
// directory remains and that the directory starts again. It guards the embedded
// NATS server's own SIGTERM handler, which calls os.Exit(0) and so skipped every
// deferred shutdown, leaving the postmaster behind.
func TestSIGTERMStopsBundledPostgres(t *testing.T) {
	if testing.Short() {
		t.Skip("starts an embedded PostgreSQL; skipped in -short")
	}
	root := t.TempDir()
	port := freeTCPPort(t)
	cmd, exited := startShutdownHelper(t, root, port)
	postmaster := postmasterPIDOf(t, filepath.Join(root, "pg"))
	if postmaster == 0 || !processAlive(postmaster) {
		t.Fatalf("no running postmaster to stop (pid %d)", postmaster)
	}
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-exited:
		if err != nil {
			t.Errorf("helper did not exit cleanly after SIGTERM: %v", err)
		}
	case <-time.After(2 * time.Minute):
		t.Fatal("helper did not exit after SIGTERM")
	}
	if processAlive(postmaster) {
		t.Fatalf("postmaster %d still running after SIGTERM to the server", postmaster)
	}
	if pid := postmasterPIDOf(t, filepath.Join(root, "pg")); pid != 0 {
		t.Fatalf("postmaster.pid left behind naming %d", pid)
	}
	_, again, err := startBundledPostgres(config.Postgres{Mode: config.PostgresBundled, DataDir: filepath.Join(root, "pg"), Port: port})
	if err != nil {
		t.Fatalf("second start failed: %v", err)
	}
	if err := again(); err != nil {
		t.Fatalf("stop second start: %v", err)
	}
}
