// SPDX-License-Identifier: BUSL-1.1
//go:build unix

package server

import (
	"bufio"
	"context"
	"net/url"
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

// A postmaster that outlived its owner (killed, crashed, host restart) must not
// make the next start of the same data directory fail.
func TestBundledPostgresRecoversPostmasterLeftByEarlierRun(t *testing.T) {
	if testing.Short() {
		t.Skip("starts an embedded PostgreSQL; skipped in -short")
	}
	dataDir := t.TempDir()
	port := freeTCPPort(t)
	firstDSN, firstBinaries, _, err := startBundledPostgresWith(config.Postgres{Mode: config.PostgresBundled, DataDir: dataDir, Port: port}, nil)
	if err != nil {
		t.Fatalf("first start: %v", err)
	}
	// The first owner never runs its stop function (that is the crash being
	// simulated, and calling it later would stop the second server, which shares
	// the data directory). Remove its private leftovers when the test ends.
	t.Cleanup(func() {
		if u, err := url.Parse(firstDSN); err == nil {
			_ = os.RemoveAll(u.Query().Get("host"))
		}
		_ = os.RemoveAll(filepath.Dir(firstBinaries))
	})
	orphan := postmasterPIDOf(t, dataDir)
	if orphan == 0 || !processAlive(orphan) {
		t.Fatalf("first postmaster not running (pid %d)", orphan)
	}
	// The first owner "dies" without stopping its database: firstStop is never
	// called before the second start.
	_, secondStop, err := startBundledPostgres(config.Postgres{Mode: config.PostgresBundled, DataDir: dataDir, Port: port})
	if err != nil {
		t.Fatalf("second start of the same data directory failed instead of recovering: %v", err)
	}
	if processAlive(orphan) {
		t.Errorf("previous postmaster %d still running after the second start", orphan)
	}
	current := postmasterPIDOf(t, dataDir)
	if current == 0 || current == orphan || !processAlive(current) {
		t.Errorf("second postmaster not running (pid %d, previous %d)", current, orphan)
	}
	if err := secondStop(); err != nil {
		t.Fatalf("stop: %v", err)
	}
	if processAlive(current) || postmasterPIDOf(t, dataDir) != 0 {
		t.Errorf("postmaster %d remains after stop", current)
	}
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
