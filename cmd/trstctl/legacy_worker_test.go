// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"testing"

	"github.com/jackc/pgx/v5"
)

// Simulate a worker that knows the old tables and the tenant but does not
// understand opt-in schedules, page leases or uncertain ServiceNow creates.
// It must neither see nor requeue this work, even with the correct tenant.
func TestLegacyWorkersCannotResumeTransferredJobs(t *testing.T) {
	ctx := t.Context()
	st := evaluationBrokerDB.Open(t)
	plan, err := st.UpgradePlan(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !plan.ScheduleProtocolApplied || len(plan.Pending) > 0 {
		t.Fatalf("installed worker version absent from upgrade inspection, pending %v", plan.PendingNames())
	}
	const tenant = "10ce381b-dd8f-40e9-8d92-61c0fc513a80"
	if err := st.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
		for _, statement := range []string{
			`INSERT INTO estate_installations(tenant_id,installation_id,name,business_unit,method,url,share_id,center,public_jwks,data,interval_minutes,ca_pem,private_egress,registered_at,next_collect_at)
     VALUES ($1,$1,'site','north','network','https://site.example',$1,'center','{}','{}',20,'','{}',now(),now())`,
			`INSERT INTO estate_uploads(tenant_id,installation_id,source,state,received_at,data_taken_at) VALUES ($1,$1,'file','queued',now(),now())`,
			`INSERT INTO estate_credentials(tenant_id,installation_id,sealed) VALUES ($1,$1,'')`,
			`INSERT INTO adcs_forests(tenant_id,forest_id,name,dns_name,source_id,relay_agent_id,ca_configs,created_at,event_sequence)
      VALUES ($1,$1,'forest','forest.example',$1,$1,'{}',now(),1)`,
			`INSERT INTO cmdb_sync_instances(tenant_id,instance_id,name,settings,state,created_at,event_sequence)
      VALUES ($1,$1,'cmdb','{}','enabled',now(),1)`,
			`INSERT INTO cmdb_sync_credentials(tenant_id,instance_id,sealed) VALUES ($1,$1,'')`,
			`INSERT INTO outbox(tenant_id,destination,payload,idempotency_key) VALUES
      ($1,'adcs.forest_read','','forest'),($1,'cmdb_sync.pass','','cmdb'),($1,'unrelated','','other')`,
		} {
			if _, err := tx.Exec(ctx, statement, tenant); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for _, version := range []string{"missing", "future-unknown", "current"} {
		t.Run(version+"-worker", func(t *testing.T) {
			want := 0
			if version == "current" {
				want = 1
			}
			if err := st.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
				if version != "current" {
					marker := version
					if version == "missing" {
						marker = ""
					}
					if _, err := tx.Exec(ctx, `SELECT set_config('trstctl.work_schedule', $1, true)`, marker); err != nil {
						return err
					}
				}
				for _, table := range []string{"estate_installations", "estate_uploads", "estate_credentials", "adcs_forests", "cmdb_sync_instances", "cmdb_sync_credentials"} {
					var got int
					if err := tx.QueryRow(ctx, `SELECT count(*) FROM `+pgx.Identifier{table}.Sanitize()+` WHERE tenant_id=$1`, tenant).Scan(&got); err != nil {
						return err
					}
					if got != want {
						t.Errorf("%s accessible rows %d, want %d", table, got, want)
					}
				}
				for _, dest := range []string{"adcs.forest_read", "cmdb_sync.pass", "unrelated"} {
					tag, err := tx.Exec(ctx, `UPDATE outbox SET attempts=attempts+1 WHERE tenant_id=$1 AND destination=$2 AND status='pending'`, tenant, dest)
					if err != nil {
						return err
					}
					count := want
					if dest == "unrelated" {
						count = 1
					}
					if tag.RowsAffected() != int64(count) {
						t.Errorf("%s claim updated %d rows, want %d", dest, tag.RowsAffected(), count)
					}
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}
