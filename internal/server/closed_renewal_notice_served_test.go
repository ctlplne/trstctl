// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// Closing one site while its mail waits for a channel ends only its own
// renewal warnings. Another identity still uses the certificate.
func TestServedClosedSiteRenewalNoticesAfterChannelSetup(t *testing.T) {
	ctx := t.Context()
	h := newOperatingServedHarness(t, config.Protocols{})
	reader := seedScopedToken(t, h.store, h.tenant, "notifications:read", "notifications:write", "identities:read", "owners:read", "owners:write")
	owner := servedCreateID(t, h, reader, "closing-owner", "/api/v1/owners", map[string]any{"kind": "team", "name": "Sites"})
	f := responseFixture{h: h, ownerID: owner, admin: reader,
		cert:  signedNotificationCertificate(t, h, owner, responseName, 5*24*time.Hour),
		relay: startSMTPRelayCapture(t, make(chan smtpCapture, 12))}
	site := closableSite(t, f)
	other, err := h.srv.orch.CreateIdentity(ctx, h.tenant, store.Identity{Kind: store.KindX509Certificate, Name: "other.drill.example", OwnerID: owner})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.srv.orch.RecordConnectorDelivery(ctx, h.tenant, store.ConnectorDeliveryReceipt{
		Destination: "connector.deploy", Connector: "nginx", Target: "web-2", IdentityID: &other.ID,
		Fingerprint: f.cert.Fingerprint, Status: "verified", IdempotencyKey: "other-site-delivery",
	}); err != nil {
		t.Fatal(err)
	}
	enqueue := func(key, destination, kind, identity string) {
		t.Helper()
		payload, err := json.Marshal(notify.Alert{Kind: kind, TenantID: h.tenant, OperationID: key,
			IdentityID: identity, CertificateID: f.cert.ID, Subject: responseName, NotAfter: *f.cert.NotAfter,
			Severity: notify.AlertSeverityWarning, Detail: key})
		if err != nil {
			t.Fatal(err)
		}
		if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
			_, err := h.srv.outbox.Enqueue(ctx, tx, orchestrator.Entry{TenantID: h.tenant, Destination: destination, IdempotencyKey: key, Payload: payload})
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	enqueue("closing-renewal", notify.DestinationRenewalFailure, notify.KindRenewalFailed, site)
	enqueue("closing-recovery", notify.DestinationRenewalRecovered, notify.KindRenewalRecovered, site)
	enqueue("open-renewal", notify.DestinationRenewalFailure, notify.KindRenewalFailed, other.ID)
	enqueue("shared-expiry", notify.DestinationExpiry, notify.KindCertificateExpiry, site)
	enqueue("shared-ca-replacement", notify.DestinationRenewalFailure, notify.KindCAReplacement, "")
	enqueue("revocation-fact", notify.DestinationRevocation, notify.KindRevokedInService, site)
	if err := h.srv.Drain(ctx); err != nil {
		t.Fatal(err)
	}
	first := f.notice(t, "closing-renewal")
	if first.SiteClosed || first.OutboxStatus != "pending" || first.LastError != "notification_receiver_not_configured" {
		t.Fatalf("expected an open warning waiting for a channel, got %s %q closed=%v", first.OutboxStatus, first.LastError, first.SiteClosed)
	}
	id := fmt.Sprint(shownOutboxID(h.tenant, first.ID))
	type notice struct {
		ID         string `json:"id"`
		Status     string `json:"status"`
		SiteClosed bool   `json:"site_closed"`
		Waiting    bool   `json:"waiting_for_channel"`
	}
	read := func(route string, page bool) notice {
		t.Helper()
		status, body := secretsReq(t, f.h, http.MethodGet, route, reader, nil)
		var response struct {
			notice
			Items []notice `json:"items"`
		}
		if status != http.StatusOK || json.Unmarshal(body, &response) != nil {
			t.Fatalf("%s returned HTTP %d or invalid JSON", route, status)
		}
		if !page {
			return response.notice
		}
		for _, item := range response.Items {
			if item.ID == id {
				return item
			}
		}
		t.Fatalf("missing renewal warning from %s", route)
		return notice{}
	}
	path := "/api/v1/notifications/" + id
	if n := read(path, false); n.SiteClosed || !n.Waiting {
		t.Fatalf("before retirement: %+v", n)
	}
	closeSite(t, f, site)
	for _, n := range []notice{read(path, false), read("/api/v1/notifications?status=pending", true)} {
		if !n.SiteClosed || n.Waiting || n.Status != "pending" {
			t.Errorf("unsent warning must keep its delivery state without promising delivery: %+v", n)
		}
	}
	if n := read("/api/v1/identities/"+site+"/application/alerts", true); n.Status != "closed" {
		t.Errorf("compact warning still asks for action: %+v", n)
	}
	if status, _ := secretsReqKey(t, h, http.MethodPost, path+"/requeue", reader, "retry-closed-renewal", map[string]any{}); status != http.StatusConflict {
		t.Errorf("retry before the worker wakes returned HTTP %d, want 409", status)
	}
	f.restart(t)
	f.h.srv.wakeWaitingNotices(ctx)
	if err := f.h.srv.Drain(ctx); err != nil {
		t.Fatal(err)
	}
	if n := read(path, false); !n.SiteClosed || n.Waiting || n.Status != store.NotificationCanceled {
		t.Errorf("after the worker wakes: %+v", n)
	}
	if n := read("/api/v1/identities/"+site+"/application/alerts", true); n.Status != "closed" {
		t.Errorf("compact warning changed after cancellation: %+v", n)
	}
	for _, key := range []string{"closing-renewal", "closing-recovery"} {
		if row := f.notice(t, key); !row.SiteClosed || row.Status != store.NotificationCanceled || row.LastError != store.ClosedSiteNotification || row.DeliveredAt != nil {
			t.Errorf("%s should be suppressed, got %s %q closed=%v", key, row.Status, row.LastError, row.SiteClosed)
		}
	}
	for _, key := range []string{"open-renewal", "shared-expiry", "shared-ca-replacement", "revocation-fact"} {
		if row := f.notice(t, key); row.SiteClosed || row.Status != "sent" || row.DeliveredAt == nil {
			t.Errorf("%s should still reach the receiver, got %s %q closed=%v", key, row.Status, row.LastError, row.SiteClosed)
		}
	}
	t.Logf("Closed site: %d SMTP envelopes after channel setup", len(f.relay.envelopes))
	if got := len(f.relay.envelopes); got != 4 {
		t.Errorf("SMTP received %d messages, want only the four active or factual notices", got)
	}
}
