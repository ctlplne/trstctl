// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"fmt"
	"testing"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/store"
)

// A failed command stops counting as needing attention once what it was about is
// settled: its expiry notice names a certificate that a newer one replaced, or its
// renewal belongs to an identity that no longer is in renewal_failed.
func TestFailedWorkCountsOnlyWhileUnresolved(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	owner, err := s.CreateOwner(ctx, store.Owner{TenantID: tenantA, Kind: store.OwnerTeam, Name: "owner"})
	if err != nil {
		t.Fatal(err)
	}
	certificate := func(n int, status string) string {
		t.Helper()
		row, err := s.UpsertCertificate(ctx, store.Certificate{TenantID: tenantA, Subject: fmt.Sprintf("CN=n%d", n), Issuer: "CN=local", Serial: fmt.Sprintf("0%d", n),
			Fingerprint: crypto.SHA256Hex([]byte(fmt.Sprint("resolved-", n))), Source: "discovery:network", Status: "active"})
		if err != nil {
			t.Fatal(err)
		}
		if status != "active" {
			exec(t, s, `UPDATE certificates SET status = $3 WHERE tenant_id = $1 AND id = $2`, row.ID, status)
		}
		return row.ID
	}
	identity := func(id, status string) {
		t.Helper()
		if err := s.UpsertIdentity(ctx, store.Identity{ID: id, TenantID: tenantA, OwnerID: owner.ID, Kind: store.KindX509Certificate, Name: id, Status: status}); err != nil {
			t.Fatal(err)
		}
	}
	const failing, renewed = "44444444-4444-4444-8444-444444444444", "55555555-5555-4555-8555-555555555555"
	identity(failing, "renewal_failed")
	identity(renewed, "deployed")
	n := 0
	failed := func(destination, payload string) {
		t.Helper()
		n++
		exec(t, s, `INSERT INTO outbox (tenant_id, destination, payload, idempotency_key, status) VALUES ($1, $2, $3::bytea, $4, 'failed')`,
			destination, []byte(payload), fmt.Sprint("resolved-", n))
	}
	still, old := certificate(1, "active"), certificate(2, "superseded")
	failed("notification.expiry", fmt.Sprintf(`{"certificate_id":%q}`, still))
	failed("notification.expiry_owner", fmt.Sprintf(`{"certificate_id":%q}`, still))
	failed("notification.expiry", fmt.Sprintf(`{"certificate_id":%q}`, old))
	failed("notification.expiry_owner", fmt.Sprintf(`{"certificate_id":%q}`, old))
	failed("ca.renew", fmt.Sprintf(`{"identity_id":%q}`, failing))
	failed("ca.renew", fmt.Sprintf(`{"identity_id":%q}`, renewed))
	failed("endpoint.renew", fmt.Sprintf(`{"identity_id":%q}`, renewed))
	failed("connector.deploy", `{"job":true}`)
	summary, err := s.GetLifecycleAutomationOutboxSummary(ctx, tenantA)
	if err != nil {
		t.Fatal(err)
	}
	// Two notices of the live certificate, the renewal of the failing identity and the deployment.
	if summary.Failed != 4 {
		t.Fatalf("failed work that needs attention = %d, want 4", summary.Failed)
	}

	page, err := s.ListNotificationOutboxPage(ctx, tenantA, 0, 100, "")
	if err != nil {
		t.Fatal(err)
	}
	renewedNotices := 0
	for _, row := range page {
		if row.CertificateRenewed {
			renewedNotices++
		}
	}
	if len(page) != 4 || renewedNotices != 2 {
		t.Fatalf("notices %d, of them for a renewed certificate %d; want 4 and 2", len(page), renewedNotices)
	}
}

func exec(t *testing.T, s *store.Store, query string, args ...any) {
	t.Helper()
	if err := s.WithTenant(t.Context(), tenantA, func(tx pgx.Tx) error {
		_, err := tx.Exec(t.Context(), query, append([]any{tenantA}, args...)...)
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

// A renewal-failure notice is marked recovered once its identity is deployed again, and
// only then: a later failure is a new incident.
func TestRenewalFailureNoticeIsRecoveredOnceTheIdentityIsDeployedAgain(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	owner, err := s.CreateOwner(ctx, store.Owner{TenantID: tenantA, Kind: store.OwnerTeam, Name: "owner"})
	if err != nil {
		t.Fatal(err)
	}
	const identity = "66666666-6666-4666-8666-666666666666"
	if err := s.UpsertIdentity(ctx, store.Identity{ID: identity, TenantID: tenantA, OwnerID: owner.ID, Kind: store.KindX509Certificate, Name: "portal", Status: "deployed"}); err != nil {
		t.Fatal(err)
	}
	notice := func(key string) {
		t.Helper()
		exec(t, s, `INSERT INTO outbox (tenant_id, destination, payload, idempotency_key, status) VALUES ($1, 'notification.renewal_failure', $2::bytea, $3, 'delivered')`,
			[]byte(fmt.Sprintf(`{"identity_id":%q}`, identity)), key)
	}
	transition := func(seq int, from, to string) {
		t.Helper()
		exec(t, s, `INSERT INTO identity_transitions (tenant_id, identity_id, seq, from_state, to_state, event_type, reason, occurred_at, idempotency_key)
			VALUES ($1, $2, $3, $4, $5, 'identity.renewal_recovered', '', now() + interval '1 second', $6)`, identity, seq, from, to, fmt.Sprint("recovered-", seq))
	}
	notice("failure-1")
	recovered := func() (n int) {
		t.Helper()
		page, err := s.ListNotificationOutboxPage(ctx, tenantA, 0, 100, "")
		if err != nil {
			t.Fatal(err)
		}
		for _, row := range page {
			if row.IncidentEnded {
				n++
			}
		}
		return n
	}
	if recovered() != 0 {
		t.Fatal("a failure that nothing recovered is marked recovered")
	}
	transition(1, "renewal_failed", "deployed")
	if recovered() != 1 {
		t.Fatal("the failure was not marked recovered after the identity was deployed again")
	}
	exec(t, s, `SELECT pg_sleep(1.2) WHERE $1::text <> ''`)
	notice("failure-2")
	if recovered() != 1 {
		t.Fatal("a later failure was marked recovered by an earlier recovery")
	}
}

// A wrong-certificate alert ends when the same endpoint, seen from the same place, is checked
// again and serves the right certificate. An earlier good check does not end a later alert.
func TestEndpointAlertEndsWithTheNextGoodCheck(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	exec(t, s, `INSERT INTO endpoint_verifications (tenant_id, endpoint_id, address, vantage, reached, mismatch, last_checked_at)
		VALUES ($1, 'web-3', '127.0.0.1:62713', 'relay', true, 'expired', now() - interval '1 hour')`)
	exec(t, s, `INSERT INTO outbox (tenant_id, destination, payload, idempotency_key, status, created_at)
		VALUES ($1, 'notification.verification', $2::bytea, 'endpoint-verify:1', 'delivered', now() - interval '30 minutes')`,
		[]byte(`{"endpoint_address":"127.0.0.1:62713","vantage":"relay"}`))
	ended := func() int {
		t.Helper()
		page, err := s.ListNotificationOutboxPage(ctx, tenantA, 0, 100, "")
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, row := range page {
			if row.IncidentEnded {
				n++
			}
		}
		return n
	}
	if ended() != 0 {
		t.Fatal("an alert that nothing ended is marked ended")
	}
	exec(t, s, `UPDATE endpoint_verifications SET mismatch = '', last_checked_at = now() - interval '10 minutes' WHERE tenant_id = $1`)
	if ended() != 1 {
		t.Fatal("the alert did not end after a good check of the same endpoint")
	}
	exec(t, s, `UPDATE endpoint_verifications SET vantage = 'local' WHERE tenant_id = $1`)
	if ended() != 0 {
		t.Fatal("a good check from another vantage ended the alert")
	}
}
