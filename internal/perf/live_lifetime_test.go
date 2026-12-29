// SPDX-License-Identifier: BUSL-1.1

package perf

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/server"
	"trstctl.com/trstctl/internal/signing"
)

// Cancel startup after the signer and database are running, before the first
// readiness probe. No caller receives a stack to close on this path.
func TestCanceledLiveReadinessCleansUpItsInstallation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var installDir string
	var signer *signing.Supervisor
	var db *pgx.ConnConfig
	stack, err := startLiveEvalStack(ctx, func(deps *server.Deps) {
		installDir = filepath.Dir(deps.CACertFile)
		signer, _ = deps.Signer.(*signing.Supervisor)
		db = deps.Store.SystemPool().Config().ConnConfig
		cancel()
	})
	if stack != nil {
		defer stack.Close()
		t.Fatal("canceled startup returned a live stack")
	}
	if installDir == "" || !errors.Is(err, context.Canceled) {
		t.Fatalf("expected cancellation after starting the signer and database, got %v", err)
	}
	if signer == nil || signer.Pid() != 0 {
		t.Error("the failed installation did not stop its supervised signer")
	}
	check, stop := context.WithTimeout(t.Context(), 2*time.Second)
	defer stop()
	if conn, err := pgx.ConnectConfig(check, db); err == nil {
		_ = conn.Close(check)
		t.Error("bundled PostgreSQL still accepts fresh connections after failed startup")
	}
	if _, err := os.Stat(installDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("failed startup retained its installation directory: stat error = %v", err)
	}
}

// The stack outlives its startup deadline: the signer child and the server run
// until Close. Bound to the startup context, the supervisor interrupted the
// signer when the deadline passed and every issuance after it failed closed
// ("signer unavailable"), which ended each nightly captured soak 90 s in
// (CI 41297454391, 41433560187, 41622602020).
func TestLiveStackOutlivesItsStartupDeadline(t *testing.T) {
	timeout, err := LiveHarnessTimeout()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	stack, err := startLiveEvalStack(ctx)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	defer stack.Close()
	cancel() // the startup deadline has passed
	time.Sleep(2 * time.Second)

	client := stack.signer.Client()
	check, stop := context.WithTimeout(context.Background(), 5*time.Second)
	defer stop()
	if client == nil || !client.Healthy(check) {
		t.Fatal("the signer stopped serving when the startup deadline passed")
	}
	if err := stack.signerRPCOverUDS(); err != nil {
		t.Fatalf("a signer RPC after the startup deadline: %v", err)
	}
	if err := stack.issueOverServedAPI(); err != nil {
		t.Fatalf("an issuance after the startup deadline: %v", err)
	}
}

func TestLiveIssuanceWaitsForItsOwnCompletedCertificate(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	stack, err := startLiveEvalStack(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer stack.Close()

	before, err := stack.store.IdempotencyResultProtectionStatus(ctx, liveTenantID)
	if err != nil {
		t.Fatal(err)
	}
	for range 5 {
		if err := stack.issueOverServedAPI(); err != nil {
			t.Fatalf("live issuance did not produce its exact certificate: %v", err)
		}
	}
	after, err := stack.store.IdempotencyResultProtectionStatus(ctx, liveTenantID)
	if err != nil {
		t.Fatal(err)
	}
	if after.RemainingLegacy() != 0 || after.SealedRowV1-before.SealedRowV1 < 5 {
		t.Errorf("five served issuances must create sealed retry results: sealed before=%d after=%d, legacy=%d",
			before.SealedRowV1, after.SealedRowV1, after.RemainingLegacy())
	}
	missing, stop := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer stop()
	if err := stack.waitForIssuedCertificate(missing, "missing-identity", "missing-transition"); err == nil {
		t.Fatal("missing issuance was reported complete")
	}
}

// A producer may hold the last available request connection when it records
// an event. Its independent journal and terminal-command checks must still
// let the request reach a delivered certificate.
func TestLiveIssuanceWithOneAvailableRequestConnection(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	stack, err := startLiveEvalStack(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer stack.Close()
	pool := stack.store.SystemPool()
	for range pool.Config().MaxConns - 1 {
		conn, err := pool.Acquire(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Release()
	}
	if err := stack.issueOverServedAPI(); err != nil {
		t.Fatal(err)
	}
}

func TestLiveReadsRequireTheCompleteServedBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "128")
		_, _ = io.WriteString(w, `{"result":"ready"}`)
	}))
	defer srv.Close()
	stack := liveEvalStack{baseURL: srv.URL, httpClient: srv.Client()}
	var parsed map[string]string
	for _, read := range []func() error{
		func() error {
			return stack.doJSON(t.Context(), http.MethodGet, "/inventory", "", nil, http.StatusOK, nil)
		},
		func() error {
			return stack.doJSON(t.Context(), http.MethodGet, "/receipt", "", nil, http.StatusOK, &parsed)
		},
		func() error { return stack.doRaw(t.Context(), http.MethodGet, "/status", "", nil, "", http.StatusOK) },
	} {
		if err := read(); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("partial served response: got %v, want unexpected EOF", err)
		}
	}
}

func TestLiveSecretRotationUsesProtectedProjectionReceipt(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	stack, err := startLiveEvalStack(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer stack.Close()
	head, err := stack.log.LastSequence(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := stack.rotateSecretOverServedAPI(); err != nil {
		t.Fatal(err)
	}
	var rotated events.Event
	var rotations int
	if err := stack.log.Replay(ctx, head, func(event events.Event) error {
		if event.Sequence > head && event.TenantID == liveTenantID && event.Type == projections.EventApplicationSecretRotated {
			rotations++
			rotated = event
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if rotations != 1 {
		t.Fatalf("one rotation request produced %d rotation events", rotations)
	}
	if err := stack.store.WithTenant(ctx, liveTenantID, func(tx pgx.Tx) error {
		_, staged, err := stack.store.StagedProjectionEventReceiptTx(ctx, tx, liveTenantID, rotated.ID, rotated.Sequence)
		if err == nil && !staged {
			t.Errorf("protected rotation event %s at %d has no staged receipt", rotated.Type, rotated.Sequence)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := stack.projector.Apply(ctx, rotated); err != nil {
		t.Fatalf("replay of the exact protected rotation: %v", err)
	}
}

// A measurement that starts while the setup's writes are still in memory waits for
// the disk when the kernel writes them out, so a started stack has flushed them
// after its last setup step.
func TestStartedLiveStackHasFlushedItsSetupWrites(t *testing.T) {
	flushes := 0
	flush := flushSetupWrites
	flushSetupWrites = func() { flushes++; flush() }
	t.Cleanup(func() { flushSetupWrites = flush })
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	flushedDuringSetup := -1
	stack, err := startLiveEvalStack(ctx, func(*server.Deps) { flushedDuringSetup = flushes })
	if err != nil {
		t.Fatal(err)
	}
	defer stack.Close()
	if flushedDuringSetup != 0 || flushes != 1 {
		t.Fatalf("flushes before the server was built = %d, after startup = %d; want 0 and 1", flushedDuringSetup, flushes)
	}
}
