// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/store"
)

// A signed renewal that the host could not install names the host's closed
// install phrase in plain words: a refused configuration test, a failed reload
// or a refused write. Any other report keeps the general cause, so free text an
// agent sent never selects or becomes the message.
func TestLatestHostRenewalFailureNamesTheHostsClosedInstallCause(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	const ownerID = "22000000-0000-4000-8000-000000000201"
	if err := s.UpsertTenant(ctx, store.Tenant{TenantID: tenantA, Name: "install causes"}); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertOwner(ctx, store.Owner{ID: ownerID, TenantID: tenantA, Kind: store.OwnerService, Name: "owner"}); err != nil {
		t.Fatal(err)
	}
	for i, tc := range []struct {
		name   string
		report string // empty: no failed receipt at all
		want   string
	}{
		{"configuration test", transport.RenewInstallFailedConfigTest, store.RenewalCauseHostConfigTest},
		{"reload", transport.RenewInstallFailedReload, store.RenewalCauseHostReload},
		{"refused write", transport.RenewInstallRefusedWrite, store.RenewalCauseHostWriteRefused},
		{"general install failure", transport.RenewInstallFailed, store.RenewalCauseIssuedNotServing},
		{"free agent text", "nginx said: please visit https://attacker.example", store.RenewalCauseIssuedNotServing},
		{"phrase with a suffix", transport.RenewInstallFailedConfigTest + " because of me", store.RenewalCauseIssuedNotServing},
		{"no receipt", "", store.RenewalCauseIssuedNotServing},
		// The alert carries the first line of what the host added.
		{"reload with detail", transport.JoinHostDetail(transport.RenewInstallFailedReload, []string{"pg_ctl: PGDATA unset", "second"}),
			store.RenewalCauseHostReload + " The host reported: pg_ctl: PGDATA unset."},
		{"free text with detail", transport.JoinHostDetail("free words", []string{"visit https://attacker.example"}), store.RenewalCauseIssuedNotServing},
	} {
		t.Run(tc.name, func(t *testing.T) {
			identityID := fmt.Sprintf("22000000-0000-4000-8000-0000000003%02d", i)
			if err := s.UpsertIdentity(ctx, store.Identity{ID: identityID, TenantID: tenantA, OwnerID: ownerID,
				Name: "install.example.test", Kind: store.KindX509Certificate, Status: "renewal_failed", Attributes: []byte(`{}`)}); err != nil {
				t.Fatal(err)
			}
			var job int64
			if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
				return tx.QueryRow(ctx, `INSERT INTO outbox(tenant_id,destination,payload,idempotency_key,required_agent_role,attempts,claim_attempts)
					VALUES($1,'endpoint.renew',$2,$3,'host',1,1) RETURNING id`,
					tenantA, []byte(fmt.Sprintf(`{"identity_id":%q,"target_id":"t-1"}`, identityID)), "install-cause-"+tc.name).Scan(&job)
			}); err != nil {
				t.Fatal(err)
			}
			key, _ := store.AgentCSRKey(tenantA, job, 0, "0123456789abcdef")
			if _, err := s.UpsertCertificate(ctx, store.Certificate{TenantID: tenantA, OwnerID: &[]string{ownerID}[0],
				Subject: "CN=install.example.test", Fingerprint: fmt.Sprintf("install-cause-cert-%d", i), IssuanceIdempotencyKey: key,
				Status: "active", Source: "issued", CreatedAt: time.Now()}); err != nil {
				t.Fatal(err)
			}
			if tc.report != "" {
				if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
					return s.ApplyConnectorDeliveryRecordedTx(ctx, tx, store.ConnectorDeliveryReceipt{
						ID: fmt.Sprintf("22000000-0000-4000-8000-0000000004%02d", i), TenantID: tenantA, OutboxID: &job, IdentityID: &[]string{identityID}[0],
						Destination: "connector.deploy", Connector: "nginx", Target: "install-target", Status: "failed", Attempts: 1,
						Reason: store.AgentFailureReported, Detail: "attempt failed on enrolled agent host-1; delivery is not confirmed: " + tc.report,
					})
				}); err != nil {
					t.Fatal(err)
				}
			}
			failure, found, err := s.LatestHostRenewalFailure(ctx, tenantA, identityID)
			if err != nil || !found {
				t.Fatalf("latest failure = %+v, %v, %v", failure, found, err)
			}
			if failure.JobID != job || failure.Cause != tc.want {
				t.Fatalf("cause for %q = %q (job %d), want %q (job %d)", tc.report, failure.Cause, failure.JobID, tc.want, job)
			}
		})
	}
}
