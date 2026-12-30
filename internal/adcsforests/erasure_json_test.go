// SPDX-License-Identifier: BUSL-1.1

package adcsforests

import (
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/privacy"
)

func TestForestErasurePreservesStructuredDataAndOtherTenants(t *testing.T) {
	w := scheduledWorld(t)
	other := uuid.NewString()
	if err := orchestrator.NewOrchestrator(w.log, w.st, nil).RegisterTenant(w.ctx, other, "other organization", "register-other"); err != nil {
		t.Fatal(err)
	}
	id := uuid.NewString()
	for _, tenant := range []string{w.tenant, other} {
		if err := w.st.WithTenant(w.ctx, tenant, func(tx pgx.Tx) error {
			for _, statement := range []string{
				`INSERT INTO adcs_programs(tenant_id,program_id,name,plan,created_by,created_at,event_sequence)
                  VALUES($1,$2,'migration','{"groups":[{"approver":"alice","name":"alicewood"}]}','planner',now(),1)`,
				`INSERT INTO adcs_groups(tenant_id,program_id,group_id,moves,event_sequence)
                  VALUES($1,$2,$2,'[{"started_by":"alice"}]',2)`,
				`INSERT INTO adcs_retirements(tenant_id,program_id,forest_id,ca_config,retired_by,retired_at,last_request_id,criteria)
                  VALUES($1,$2,$2,'authority','reviewer',now(),1,'[{"detail":"alice approved"}]')`,
			} {
				if _, err := tx.Exec(w.ctx, statement, tenant, id); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	erasure, err := w.st.SelectPrivacySubjectErasure(w.ctx, w.tenant, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if n := erasure.Counts["person_columns"]; n != 3 {
		t.Fatalf("found %d mentions, want three", n)
	}
	for range 2 {
		if err := w.st.WithTenant(w.ctx, w.tenant, func(tx pgx.Tx) error { return w.st.ApplyPrivacySubjectErasedTx(w.ctx, tx, erasure) }); err != nil {
			t.Fatal(err)
		}
		for tenant, want := range map[string]string{w.tenant: privacy.Placeholder(privacy.SubjectRef(w.tenant, "alice")), other: "alice"} {
			var approver, group, starter, detail string
			if err := w.st.WithTenant(w.ctx, tenant, func(tx pgx.Tx) error {
				return tx.QueryRow(w.ctx, `SELECT p.plan#>>'{groups,0,approver}',p.plan#>>'{groups,0,name}',g.moves#>>'{0,started_by}',r.criteria#>>'{0,detail}'
     FROM adcs_programs p JOIN adcs_groups g USING (tenant_id,program_id)
     JOIN adcs_retirements r USING (tenant_id,program_id)
     WHERE p.tenant_id=$1 AND p.program_id=$2`, tenant, id).Scan(&approver, &group, &starter, &detail)
			}); err != nil {
				t.Fatal(err)
			}
			if approver != want || starter != want || detail != want+" approved" || group != "alicewood" {
				t.Fatalf("unexpected JSON after erasure in %s: %q %q %q %q", tenant, approver, group, starter, detail)
			}
		}
	}
}
