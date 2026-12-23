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
