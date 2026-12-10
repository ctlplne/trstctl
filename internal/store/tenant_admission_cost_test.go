// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"trstctl.com/trstctl/internal/store"
)

// Capture the admission query and its real parameters from the tenant batch.
type admissionPlanTracer struct {
	setupTracer
	statement capturedQuery
}

func (tr *admissionPlanTracer) TraceBatchQuery(_ context.Context, _ *pgx.Conn, data pgx.TraceBatchQueryData) {
	if strings.Contains(data.SQL, "FROM idempotency_keys") {
		tr.statement = capturedQuery{sql: data.SQL, args: append([]any(nil), data.Args...)}
	}
}

func TestTenantAdmissionDoesNotScanOrdinaryRequestReceipts(t *testing.T) {
	ctx := t.Context()
	s := newStore(t)
	seedTwoTenants(t, s)
	// A lookalike key must not deny service. An actual receiver from another
	// tenant must not deny it either, even with a shared prepared query plan.
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO idempotency_keys (tenant_id,key,status,request_binding)
			SELECT $1,'trstctl.internal.tenant-offboard.v10/' || n,'completed',''
			FROM generate_series(1,16384) n`, tenantA)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.WithTenant(ctx, tenantB, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO idempotency_keys (tenant_id,key,status,request_binding)
			VALUES ($1,$2,'completed','')`, tenantB, store.TenantOffboardReceiverKeyPrefix+"existing-receiver")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SystemPool().Exec(ctx, "ANALYZE idempotency_keys"); err != nil {
		t.Fatal(err)
	}
	tracer := &admissionPlanTracer{}
	reader, err := store.Open(ctx, testDSN, store.WithQueryTracer(tracer))
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	if err := reader.RequireLiveTenantService(ctx, tenantA); err != nil {
		t.Fatal(err)
	}
	q := tracer.statement
	if q.sql == "" {
		t.Fatal("the tenant admission batch did not read the command receipts")
	}
	if pending, err := s.TenantOffboardPending(ctx, tenantB); err != nil || !pending {
		t.Fatalf("retained completed receiver must still block tenant B: pending=%v err=%v", pending, err)
	}

	if pages := genericTenantPlanBuffers(t, s, q); pages > 64 {
		t.Fatalf("checking five tenant admission conditions read %d buffers with 16,384 unrelated receipt keys, want at most 64", pages)
	}
}

func genericTenantPlanBuffers(t *testing.T, s *store.Store, q capturedQuery) int {
	t.Helper()
	ctx := t.Context()
	var raw []byte
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SET LOCAL plan_cache_mode=force_generic_plan"); err != nil {
			return err
		}
		const name = "tenant_cost_test"
		if _, err := tx.Conn().Prepare(ctx, name, q.sql); err != nil {
			return err
		}
		defer func() { _ = tx.Conn().Deallocate(ctx, name) }()
		params := make([]string, len(q.args))
		for i := range params {
			params[i] = fmt.Sprintf("$%d", i+1)
		}
		explain := "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) EXECUTE " + name + "(" + strings.Join(params, ",") + ")"
		return tx.QueryRow(ctx, explain, append([]any{pgx.QueryExecModeSimpleProtocol}, q.args...)...).Scan(&raw)
	}); err != nil {
		t.Fatal(err)
	}
	var plan []struct {
		Plan struct {
			Hits  int `json:"Shared Hit Blocks"`
			Reads int `json:"Shared Read Blocks"`
		}
	}
	if err := json.Unmarshal(raw, &plan); err != nil || len(plan) != 1 {
		t.Fatalf("invalid query plan: %v", err)
	}
	return plan[0].Plan.Hits + plan[0].Plan.Reads
}
