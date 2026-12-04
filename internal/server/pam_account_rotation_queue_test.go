// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/eventstest"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

func TestPAMAccountRotationWorkerSharesTenantsAndSchedulesRetry(t *testing.T) {
	if testing.Short() {
		t.Skip("starts PostgreSQL and embedded NATS")
	}
	ctx := t.Context()
	st := newServerTestStore(t)
	log, err := eventstest.OpenFixture(ctx, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	const firstTenant = "17400000-0000-4000-8000-000000000001"
	const secondTenant = "17400000-0000-4000-8000-000000000002"
	for _, tenant := range []string{firstTenant, secondTenant} {
		if err := st.UpsertTenant(ctx, store.Tenant{TenantID: tenant, Name: "rotation worker"}); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().UTC().Truncate(time.Second)
	seed := func(tenant string, count int, base int) string {
		t.Helper()
		var last string
		err := st.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
			for n := 0; n < count; n++ {
				id := fmt.Sprintf("17400000-0000-4000-8000-%012d", base+n)
				ended := now.Add(-time.Hour).Add(time.Duration(n) * time.Second)
				if err := st.ApplyPAMSessionStartedTx(ctx, tx, store.PAMSession{
					TenantID: tenant, ID: id, TargetType: "webconsole", TargetID: "console",
					Role: "account", Status: store.PAMSessionStatusExpired,
					Subject: "operator", RequestedBy: "operator", StartedAt: ended.Add(-time.Hour),
					ExpiresAt: ended, EndedAt: &ended, AccountRotationProvider: "provider",
				}); err != nil {
					return err
				}
				last = id
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		return last
	}
	seed(firstTenant, 100, 1)
	secondID := seed(secondTenant, 1, 1000)
	service := &pamService{
		accountRotationMu: new(sync.Mutex),
		store:             st, log: log, projector: projections.New(st, projections.WithCanonicalEventSource(log)),
		clock: func() time.Time { return now },
	}
	failedCalls, queuedCalls := 0, 0
	service.rotation.afterSession = func(_ context.Context, tenantID, _, _, _ string, _ time.Time) (string, error) {
		if tenantID == firstTenant {
			failedCalls++
			return "", errors.New("provider unavailable")
		}
		queuedCalls++
		return "rotation-command", nil
	}
	if err := service.rotateEndedWebConsoleAccounts(ctx); err == nil {
		t.Fatal("a failed rotation was not reported")
	}
	var commandID string
	if err := st.SystemPool().QueryRow(ctx, `SELECT account_rotation_command_id FROM pam_sessions
		WHERE tenant_id=$1 AND id=$2`, secondTenant, secondID).Scan(&commandID); err != nil {
		t.Fatal(err)
	}
	if commandID != "rotation-command" || queuedCalls != 1 || failedCalls != 5 {
		t.Fatalf("tenant rotation results: command=%q queued=%d failed=%d", commandID, queuedCalls, failedCalls)
	}
	if err := service.rotateEndedWebConsoleAccounts(ctx); err == nil {
		t.Fatal("the next pending rotation failure was not reported")
	}
	if failedCalls != 10 || queuedCalls != 1 {
		t.Fatalf("retry schedule did not move to the next sessions: failed=%d queued=%d", failedCalls, queuedCalls)
	}
	now = now.Add(2 * time.Minute)
	service.rotation.afterSession = func(_ context.Context, _, _, _, sessionID string, _ time.Time) (string, error) {
		return "rotation-" + sessionID, nil
	}
	if err := service.rotateEndedWebConsoleAccounts(ctx); err != nil {
		t.Fatal(err)
	}
	const firstID = "17400000-0000-4000-8000-000000000001"
	var retried int
	if err := st.SystemPool().QueryRow(ctx, `SELECT count(*) FROM pam_account_rotation_retries
		WHERE tenant_id=$1 AND session_id=$2`, firstTenant, firstID).Scan(&retried); err != nil {
		t.Fatal(err)
	}
	if err := st.SystemPool().QueryRow(ctx, `SELECT account_rotation_command_id FROM pam_sessions
		WHERE tenant_id=$1 AND id=$2`, firstTenant, firstID).Scan(&commandID); err != nil {
		t.Fatal(err)
	}
	if retried != 0 || commandID != "rotation-"+firstID {
		t.Fatalf("completed rotation kept retry state: retry_rows=%d command=%q", retried, commandID)
	}
}
