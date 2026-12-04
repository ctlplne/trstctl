// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/dynsecret"
	"trstctl.com/trstctl/internal/store"
)

type deadlineDecoyProvider struct {
	deadlineSeen bool
}

func (*deadlineDecoyProvider) Name() string { return "warehouse" }

func (*deadlineDecoyProvider) Generate(context.Context, dynsecret.GenerateRequest) (dynsecret.Credential, error) {
	return dynsecret.Credential{}, errors.New("generation is unavailable in this test")
}

func (*deadlineDecoyProvider) Revoke(context.Context, string) error { return nil }

func (*deadlineDecoyProvider) DecoyAuthLogEnabled() bool { return true }

func (p *deadlineDecoyProvider) DecoyFailedLogins(ctx context.Context, cursor dynsecret.DecoyLogCursor, _ map[string]bool) ([]dynsecret.DecoyFailedLogin, dynsecret.DecoyLogCursor, error) {
	deadline, ok := ctx.Deadline()
	p.deadlineSeen = ok && time.Until(deadline) > 0 && time.Until(deadline) <= defaultDecoyProviderReadTimeout
	return nil, cursor, errors.New("provider read unavailable")
}

func TestDecoyProviderReadHasDeadline(t *testing.T) {
	provider := &deadlineDecoyProvider{}
	s := &Server{}
	_, failed := s.watchDecoyAuthLogs(t.Context(), "tenant", []store.HoneyToken{{ID: "decoy", DBProviderID: provider.Name(), DBRole: "decoy_role"}}, []dynsecret.Provider{provider})
	if !provider.deadlineSeen || failed["decoy"] == nil {
		t.Fatal("provider read did not receive a bounded context and report its failure")
	}
}

func TestDecoyWatcherChecksTenantsIndependently(t *testing.T) {
	secondChecked := make(chan struct{})
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	err := runTenantDecoyChecks(ctx, []string{"first", "second"}, func(_ context.Context, tenantID string) error {
		if tenantID == "second" {
			close(secondChecked)
			return nil
		}
		select {
		case <-secondChecked:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	})
	if err != nil {
		t.Fatalf("second tenant did not complete while the first waited: %v", err)
	}
}

type watchDecoyProvider struct {
	name    string
	wait    bool
	started chan struct{}
	entered sync.Once
}

func (p *watchDecoyProvider) Name() string { return p.name }
func (*watchDecoyProvider) Generate(context.Context, dynsecret.GenerateRequest) (dynsecret.Credential, error) {
	return dynsecret.Credential{}, errors.New("generation is unavailable in this test")
}
func (*watchDecoyProvider) Revoke(context.Context, string) error { return nil }
func (p *watchDecoyProvider) DecoyCounter(ctx context.Context, _ string) (dynsecret.DecoyCounter, bool, error) {
	if p.wait {
		p.entered.Do(func() { close(p.started) })
		<-ctx.Done()
		return dynsecret.DecoyCounter{}, false, ctx.Err()
	}
	return dynsecret.DecoyCounter{Sessions: 1}, true, nil
}
func (*watchDecoyProvider) DecoyElsewhere(context.Context, string) ([]string, error) { return nil, nil }

func TestServedDecoyWatchChecksOtherTenantDuringProviderRead(t *testing.T) {
	const secondTenant = "22222222-2222-2222-2222-222222222222"
	firstID := "11111111-1111-4111-8111-111111111112"
	secondID := "22222222-2222-4222-8222-222222222223"
	waiting := &watchDecoyProvider{name: "warehouse-pg", wait: true, started: make(chan struct{})}
	ready := &watchDecoyProvider{name: "warehouse-pg"}
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.EnableSecretsAPI = true
		d.TenantDynamicSecretProviders = DynamicSecretProviderRegistry{
			servedTestTenant: {waiting}, secondTenant: {ready},
		}
		d.DecoyLoginWatchInterval = time.Hour
		d.DecoyLoginWatchGapGrace = time.Nanosecond
	})
	registerServedTenantID(t, h, secondTenant, "Second decoy tenant")
	for _, fixture := range []struct{ tenantID, decoyID, leaseID, role string }{
		{h.tenant, firstID, "lease-first", "watch_first"},
		{secondTenant, secondID, "lease-second", "watch_second"},
	} {
		if err := h.store.WithTenant(t.Context(), fixture.tenantID, func(tx pgx.Tx) error {
			if _, err := tx.Exec(t.Context(), `INSERT INTO dynamic_secret_leases
      (tenant_id, id, tenant_epoch, idempotency_key, request_binding, provider, role,
       backend_ref, sealed_credential, state, issue_outbox_id, issued_at, expires_at, hard_expires_at, updated_at)
       VALUES ($1,$2,'watch-epoch','watch-idempotency','sha256:watch','warehouse-pg','decoy',
       $3, decode('01','hex'),'active', 9101,now(),now()+interval '1 hour',now()+interval '1 hour',now())`,
				fixture.tenantID, fixture.leaseID, fixture.role); err != nil {
				return err
			}
			_, err := tx.Exec(t.Context(), `INSERT INTO honey_tokens
      (id, tenant_id, kind, name, placement, token_hash, state, created_at,
       db_provider_id, db_lease_id, db_role)
       VALUES ($1,$2,'database','watch decoy','operations',$5,'active',now(),
       'warehouse-pg',$3,$4)`, fixture.decoyID, fixture.tenantID, fixture.leaseID, fixture.role, fixture.decoyID)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	h.srv.decoyWatchFailures.failing(firstID, time.Now().Add(-time.Minute))
	watchCtx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- h.srv.WatchDecoyLoginsOnce(watchCtx) }()
	select {
	case <-waiting.started:
	case <-watchCtx.Done():
		t.Fatal("first tenant provider read did not start")
	}
	deadline := time.NewTimer(4 * time.Second)
	defer deadline.Stop()
	for {
		var state string
		if err := h.store.SystemPool().QueryRow(watchCtx,
			`SELECT state FROM honey_tokens WHERE tenant_id = $1 AND id = $2`, secondTenant, secondID).Scan(&state); err != nil {
			t.Fatal(err)
		}
		if state == "triggered" {
			break
		}
		select {
		case <-deadline.C:
			t.Fatal("second tenant was not checked while the first provider read waited")
		case <-time.After(25 * time.Millisecond):
		}
	}
	if err := <-done; err == nil {
		t.Fatal("the unavailable first tenant provider was not reported")
	}
	var gapSince *time.Time
	if err := h.store.SystemPool().QueryRow(t.Context(),
		`SELECT watch_gap_since FROM honey_tokens WHERE tenant_id = $1 AND id = $2`, h.tenant, firstID).Scan(&gapSince); err != nil {
		t.Fatal(err)
	}
	if gapSince == nil {
		t.Fatal("first tenant monitoring gap was not recorded after its bounded read")
	}
}

type behindDecoyProvider struct{}

func (behindDecoyProvider) Name() string { return "warehouse" }
func (behindDecoyProvider) Generate(context.Context, dynsecret.GenerateRequest) (dynsecret.Credential, error) {
	return dynsecret.Credential{}, errors.New("generation is unavailable in this test")
}
func (behindDecoyProvider) Revoke(context.Context, string) error { return nil }
func (behindDecoyProvider) DecoyAuthLogEnabled() bool            { return true }
func (behindDecoyProvider) DecoyFailedLogins(_ context.Context, cursor dynsecret.DecoyLogCursor, _ map[string]bool) ([]dynsecret.DecoyFailedLogin, dynsecret.DecoyLogCursor, error) {
	cursor.Behind = true
	return nil, cursor, nil
}

// C0489: a reader that stays behind the server log for several reads in a row
// leaves its decoys unwatched, so the monitoring-gap alert can fire.
func TestC0489ReaderStayingBehindLeavesDecoysUnwatched(t *testing.T) {
	s := &Server{}
	decoys := []store.HoneyToken{{ID: "decoy", DBProviderID: "warehouse", DBRole: "decoy_role"}}
	providers := []dynsecret.Provider{behindDecoyProvider{}}
	for i := 1; i < decoyAuthLogBehindReads; i++ {
		if _, failed := s.watchDecoyAuthLogs(t.Context(), "tenant", decoys, providers); failed["decoy"] != nil {
			t.Fatalf("read %d already unwatched", i)
		}
	}
	if _, failed := s.watchDecoyAuthLogs(t.Context(), "tenant", decoys, providers); failed["decoy"] == nil {
		t.Fatal("a reader behind for several reads still counts as watching")
	}
}

type cursorDecoyProvider struct{ seen []dynsecret.DecoyLogCursor }

func (*cursorDecoyProvider) Name() string { return "warehouse-pg" }
func (*cursorDecoyProvider) Generate(context.Context, dynsecret.GenerateRequest) (dynsecret.Credential, error) {
	return dynsecret.Credential{}, errors.New("generation is unavailable in this test")
}
func (*cursorDecoyProvider) Revoke(context.Context, string) error { return nil }
func (*cursorDecoyProvider) DecoyAuthLogEnabled() bool            { return true }
func (p *cursorDecoyProvider) DecoyFailedLogins(_ context.Context, cursor dynsecret.DecoyLogCursor, _ map[string]bool) ([]dynsecret.DecoyFailedLogin, dynsecret.DecoyLogCursor, error) {
	p.seen = append(p.seen, cursor)
	return nil, dynsecret.DecoyLogCursor{File: "log/postgresql.json", Offset: 4096}, nil
}

// C0489/N0183: the log read position is saved, so a restart resumes there
// instead of reading the current log from offset 0 again.
func TestC0489DecoyLogCursorSurvivesRestart(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) { d.EnableSecretsAPI = true })
	provider := &cursorDecoyProvider{}
	decoys := []store.HoneyToken{{ID: "decoy", DBProviderID: provider.Name(), DBRole: "decoy_role"}}
	if _, failed := h.srv.watchDecoyAuthLogs(t.Context(), h.tenant, decoys, []dynsecret.Provider{provider}); len(failed) != 0 {
		t.Fatalf("first read failed: %v", failed)
	}
	h.srv.decoyAuthLogs = decoyAuthLogCursors{} // a restart forgets memory
	if _, failed := h.srv.watchDecoyAuthLogs(t.Context(), h.tenant, decoys, []dynsecret.Provider{provider}); len(failed) != 0 {
		t.Fatalf("second read failed: %v", failed)
	}
	if len(provider.seen) != 2 || provider.seen[0].Offset != 0 || provider.seen[1].Offset != 4096 || provider.seen[1].File != "log/postgresql.json" {
		t.Fatalf("cursors given to the reader = %+v, want a second read resuming at 4096", provider.seen)
	}
}
