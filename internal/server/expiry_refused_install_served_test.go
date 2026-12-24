// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/store"
)

// A server that refuses its new certificate keeps the old one. The inventory calls that one
// replaced, and its end still needs a person: the owner is asked by name and hears why, the
// backup hears the same, and the warning ends when the server serves the replacement.
func TestServedExpiryOfACertificateWhoseReplacementWasRefused(t *testing.T) {
	f := setupExpiryAssignment(t, true, true)
	ctx, tenant := t.Context(), f.h.tenant
	identity, err := f.h.store.CreateIdentity(ctx, store.Identity{TenantID: tenant, Kind: store.KindX509Certificate, Name: responseName, OwnerID: f.ownerID})
	if err != nil {
		t.Fatal(err)
	}
	identity.Status = "renewal_failed"
	if err := f.h.store.UpsertIdentity(ctx, identity); err != nil {
		t.Fatal(err)
	}
	served := func(fingerprint, id string, at time.Time) {
		t.Helper()
		if err := f.h.store.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
			return f.h.store.ApplyConnectorDeliveryRecordedTx(ctx, tx, store.ConnectorDeliveryReceipt{ID: id, TenantID: tenant, IdentityID: &identity.ID,
				Destination: "connector.deploy", Connector: "nginx", Target: "web-1", Fingerprint: fingerprint, Status: "verified", IdempotencyKey: id, CreatedAt: at, UpdatedAt: at})
		}); err != nil {
			t.Fatal(err)
		}
	}
	served(f.cert.Fingerprint, "88888888-8888-4888-8888-000000000001", time.Now().Add(-time.Hour))
	replacement := signedNotificationCertificate(t, f.h, f.ownerID, responseName, 60*24*time.Hour)
	if err := f.h.store.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
		return f.h.store.SetCertificateSupersededTx(ctx, tx, tenant, f.cert.Fingerprint, time.Now())
	}); err != nil {
		t.Fatal(err)
	}

	f.run(t)
	detail := func(notice store.NotificationOutboxRecord) string {
		t.Helper()
		var alert notify.Alert
		if err := json.Unmarshal(notice.Payload, &alert); err != nil {
			t.Fatal(err)
		}
		return alert.Detail
	}
	team := f.notice(t, "expiry:"+f.cert.ID)
	if text := detail(team); !strings.HasPrefix(text, notify.ReplacementNotInstalled) || strings.Contains(text, "No eligible personal contact") {
		t.Fatalf("the team reads %q, want why the certificate still ends and no complaint about the contacts", text)
	}
	personal := f.notice(t, "expiry-person:"+f.cert.ID)
	if text := detail(personal); !strings.HasPrefix(text, notify.ReplacementNotInstalled) || !strings.Contains(text, "You own this certificate") {
		t.Fatalf("the owner reads %q, want the reason and what to do", text)
	}
	if personal.CertificateRenewed || team.CertificateRenewed {
		t.Fatal("the warning reads renewed while the server still serves the old certificate")
	}

	// Nobody answers. The scheduler wakes when the answer time ends, not at its next check.
	f.h.srv.lifecycleInterval = 10 * time.Minute
	if err := f.h.store.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE outbox SET expiry_due_at = now() + interval '30 seconds' WHERE tenant_id = $1 AND id = $2`, tenant, personal.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if wait := f.h.srv.nextLifecycleSweep(ctx, time.Now()); wait > 31*time.Second {
		t.Fatalf("the next sweep waits %s although an answer is due in 30 seconds", wait)
	}
	f.advance(t, time.Now().Add(time.Minute))
	after := f.notice(t, personal.IdempotencyKey)
	if after.NextNoticeID == nil {
		t.Fatal("the unanswered request was not passed on")
	}
	backup, err := f.h.store.GetNotificationOutbox(ctx, tenant, *after.NextNoticeID)
	if err != nil {
		t.Fatal(err)
	}
	if text := detail(backup); !strings.HasPrefix(text, notify.ReplacementNotInstalled) || !strings.Contains(text, "next responder") {
		t.Fatalf("the backup reads %q, want the reason and what to do", text)
	}
	f.respond(t, backup, "robin", "accept", "refused-install-accept", http.StatusOK)
	f.checkResponse(t, backup, "accepted", "robin")

	served(replacement.Fingerprint, "88888888-8888-4888-8888-000000000002", time.Now())
	if !f.notice(t, team.IdempotencyKey).CertificateRenewed {
		t.Fatal("the warning still needs attention although the server serves the replacement")
	}
}
