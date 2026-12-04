// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

// M0088: the id of these upserts is a global uuid, so a projection running as
// the table owner (RLS bypassed) must refuse to overwrite a row that another
// tenant owns instead of rewriting it.
func TestM0088UpsertsRefuseAnotherTenantsRow(t *testing.T) {
	st := newStore(t)
	seedTwoTenants(t, st)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Microsecond)
	apply := func(tenant string, fn func(tx pgx.Tx) error) error {
		return st.WithTenantProjection(ctx, tenant, fn)
	}
	cases := []struct {
		name  string
		table string
		id    string
		col   string
		write func(tenant string, tx pgx.Tx, marker string) error
	}{
		{"api_tokens", "api_tokens", raceUUID(88, 1), "subject", func(tenant string, tx pgx.Tx, marker string) error {
			return st.ApplyAPITokenCreatedTx(ctx, tx, store.APITokenRecord{ID: raceUUID(88, 1), TenantID: tenant, TokenHash: "hash-" + marker, Subject: marker, Scopes: []string{"read"}, CreatedAt: now})
		}},
		{"incident_executions", "incident_executions", raceUUID(88, 2), "reason", func(tenant string, tx pgx.Tx, marker string) error {
			return st.ApplyIncidentExecutionRecordedTx(ctx, tx, store.IncidentExecution{ID: raceUUID(88, 2), TenantID: tenant, CompromisedIdentityID: raceUUID(88, 20), Status: "recorded", Phase: "done", Reason: marker, RevocationStatus: "none", CreatedBy: "op", CreatedAt: now, UpdatedAt: now})
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := apply(tenantA, func(tx pgx.Tx) error { return tc.write(tenantA, tx, "owner-a") }); err != nil {
				t.Fatalf("tenant A first write: %v", err)
			}
			err := apply(tenantB, func(tx pgx.Tx) error { return tc.write(tenantB, tx, "intruder-b") })
			if err == nil || !strings.Contains(err.Error(), "already owned by another tenant") {
				t.Fatalf("tenant B overwrite = %v, want an ownership refusal", err)
			}
			var tenant, val string
			if err := st.SystemPool().QueryRow(ctx, `SELECT tenant_id::text, `+tc.col+` FROM `+tc.table+` WHERE id = $1::uuid`, tc.id).Scan(&tenant, &val); err != nil {
				t.Fatal(err)
			}
			if tenant != tenantA || val != "owner-a" {
				t.Fatalf("row was rewritten: tenant=%s value=%s", tenant, val)
			}
			if err := apply(tenantA, func(tx pgx.Tx) error { return tc.write(tenantA, tx, "owner-a-again") }); err != nil {
				t.Fatalf("same-tenant replay must still converge: %v", err)
			}
		})
	}
}
