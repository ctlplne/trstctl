// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// The checklist says why a revoked certificate still holds its CA key and until when; a
// dependent that has ended, or that was never revoked, keeps the general detail.
func TestRetirementChecklistExplainsRevokedDependents(t *testing.T) {
	st, _ := newTenantLifecycleProjectionStore(t)
	ctx := t.Context()
	const tenant = "34000000-0000-4000-8000-000000000001"
	now := time.Now().UTC().Truncate(time.Second)
	rows := []struct {
		id, fingerprint string
		revoked         bool
		ends            time.Time
	}{
		{"34000000-0000-4000-8000-0000000000a1", "aa", true, now.Add(48 * time.Hour)},
		{"34000000-0000-4000-8000-0000000000a2", "bb", true, now.Add(-time.Hour)},
		{"34000000-0000-4000-8000-0000000000a3", "cc", false, now.Add(48 * time.Hour)},
	}
	if err := st.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
		for _, row := range rows {
			var revokedAt *time.Time
			status := "active"
			if row.revoked {
				revokedAt, status = &now, "revoked"
			}
			if _, err := tx.Exec(ctx, `INSERT INTO certificates (id, tenant_id, subject, serial, fingerprint, status, revoked_at, not_after)
				VALUES ($1, $2, 'leaf', $3, $3, $4, $5, $6)`, row.id, tenant, row.fingerprint, status, revokedAt, row.ends); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	var dependents []RetirementDependent
	for _, row := range rows {
		dependents = append(dependents, RetirementDependent{Kind: "credential", Ref: row.id, Detail: "general"})
	}
	(&API{store: st}).explainRevokedDependents(ctx, tenant, dependents, now)
	if !strings.Contains(dependents[0].Detail, rows[0].ends.Format(time.RFC3339)) || !strings.Contains(dependents[0].Detail, "last revocation list") ||
		dependents[1].Detail != "general" || dependents[2].Detail != "general" {
		t.Fatalf("details: %+v", dependents)
	}
}
