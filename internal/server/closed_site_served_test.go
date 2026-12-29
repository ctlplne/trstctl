// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

const closedSiteTargetID = "77777777-7777-4777-8777-00000000c501"

// closableSite gives the fixture's certificate a deployed identity and destination, so that the
// site can be taken out of service.
func closableSite(t *testing.T, f responseFixture) string {
	t.Helper()
	ctx, tenant := t.Context(), f.h.tenant
	if err := f.h.store.UpsertDeploymentTarget(ctx, store.DeploymentTarget{ID: closedSiteTargetID, TenantID: tenant, Name: "web-1", Type: "nginx", Config: json.RawMessage(`{}`), Enabled: true}); err != nil {
		t.Fatal(err)
	}
	identity, err := f.h.store.CreateIdentity(ctx, store.Identity{TenantID: tenant, Kind: store.KindX509Certificate, Name: responseName, OwnerID: f.ownerID,
		Attributes: json.RawMessage(`{"deployment_target_id":"` + closedSiteTargetID + `"}`)})
	if err != nil {
		t.Fatal(err)
	}
	// A server that took no new certificate: the old one still ends, so its owner is asked.
	identity.Status = "renewal_failed"
	if err := f.h.store.UpsertIdentity(ctx, identity); err != nil {
		t.Fatal(err)
	}
	const receipt = "77777777-7777-4777-8777-00000000c502"
	if err := f.h.store.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
		return f.h.store.ApplyConnectorDeliveryRecordedTx(ctx, tx, store.ConnectorDeliveryReceipt{ID: receipt, TenantID: tenant, IdentityID: &identity.ID,
			Destination: "connector.deploy", Connector: "nginx", Target: "web-1", Fingerprint: f.cert.Fingerprint, Status: "verified", IdempotencyKey: receipt,
			CreatedAt: time.Now(), UpdatedAt: time.Now()})
	}); err != nil {
		t.Fatal(err)
	}
	return identity.ID
}

func closeSite(t *testing.T, f responseFixture, identityID string) {
	t.Helper()
	admin := seedScopedToken(t, f.h.store, f.h.tenant, "identities:read", "identities:write", "certs:issue", "connectors:write")
	if _, body, got := closeSitesAs(t, f.h, admin, "close-the-site", false, identityID); len(got.Items) != 1 || got.Items[0].Result != "closed" {
		t.Fatalf("close = %s", body)
	}
}

// publishRevocation lets the queued revocation of the closed site reach the inventory.
func publishRevocation(t *testing.T, f responseFixture) {
	t.Helper()
	if err := f.h.srv.Drain(t.Context()); err != nil {
		t.Fatal(err)
	}
}

// A request that waits for an answer when the site is closed is passed on to nobody, and no
// warning about the site asks for attention any more. The history stays.
func TestServedClosingASiteEndsItsExpiryRequest(t *testing.T) {
	f := setupWritableResponder(t)
	identityID := closableSite(t, f)
	f.run(t)
	personal := f.notice(t, "expiry-person:"+f.cert.ID)
	team := f.notice(t, "expiry:"+f.cert.ID)
	if personal.SiteClosed || team.SiteClosed || personal.ExpiryDue == nil {
		t.Fatalf("before the close: personal %+v", personal)
	}
	for len(f.relay.envelopes) > 0 {
		<-f.relay.envelopes
	}
	closeSite(t, f, identityID)
	// Before the revocation is published the inventory still calls the certificate active.
	leftOnHost(t, f)
	publishRevocation(t, f)

	f.advance(t, personal.ExpiryDue.Add(time.Second))
	f.advance(t, personal.ExpiryDue.Add(time.Hour))
	if sent := len(f.relay.envelopes); sent != 0 {
		t.Fatalf("%d mails went out about a closed site", sent)
	}
	for _, key := range []string{personal.IdempotencyKey, team.IdempotencyKey} {
		if !f.notice(t, key).SiteClosed {
			t.Fatalf("%s is not closed with its site", key)
		}
	}
	f.respond(t, f.notice(t, personal.IdempotencyKey), "alex", "accept", "accept-a-closed-site", http.StatusConflict)
	status, body := secretsReq(t, f.h, http.MethodGet, fmt.Sprintf("/api/v1/notifications/%d", shownOutboxID(f.h.tenant, team.ID)), f.admin, nil)
	if status != http.StatusOK || !strings.Contains(string(body), `"site_closed":true`) {
		t.Fatalf("the warning reads HTTP %d %s", status, body)
	}

	// The check of the destination is over too, and the file left on the host is a chore.
	if _, err := f.h.store.ClosedSiteFingerprints(t.Context(), f.h.tenant, []string{f.cert.Fingerprint}); err != nil {
		t.Fatal(err)
	}
	if err := f.h.store.WithTenant(t.Context(), f.h.tenant, func(tx pgx.Tx) error {
		_, err := tx.Exec(t.Context(), `INSERT INTO endpoint_verifications (tenant_id, endpoint_id, address, vantage, reached, last_checked_at, event_sequence)
			VALUES ($1, $2, '127.0.0.1:443', 'relay', false, now(), 1)`, f.h.tenant, closedSiteTargetID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	unreachable := []byte(`{"endpoint_address":"127.0.0.1:443","vantage":"relay"}`)
	if closed, err := f.h.store.NotificationSiteClosed(t.Context(), f.h.tenant, "notification.verification", unreachable); err != nil || !closed {
		t.Fatalf("the unreachable endpoint of a closed site: closed=%v %v", closed, err)
	}
	checkLeftoverRank(t, f)
}

func leftOnHost(t *testing.T, f responseFixture) {
	t.Helper()
	ctx, tenant, now := t.Context(), f.h.tenant, time.Now().UTC()
	const sourceID, runID, findingID = "77777777-7777-4777-8777-00000000c503", "77777777-7777-4777-8777-00000000c504", "77777777-7777-4777-8777-00000000c505"
	if err := f.h.store.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
		if err := f.h.store.ApplyDiscoverySourceUpsertedTx(ctx, tx, store.DiscoverySource{ID: sourceID, TenantID: tenant, Kind: "filesystem", Name: "host files", Config: []byte(`{}`), CreatedAt: now, UpdatedAt: now}); err != nil {
			return err
		}
		if err := f.h.store.ApplyDiscoveryRunQueuedTx(ctx, tx, store.DiscoveryRun{ID: runID, TenantID: tenant, SourceID: sourceID, Status: "queued", RequestedBy: "test", CreatedAt: now}); err != nil {
			return err
		}
		return f.h.store.ApplyDiscoveryFindingRecordedTx(ctx, tx, store.DiscoveryFinding{ID: findingID, TenantID: tenant, RunID: runID, SourceID: sourceID,
			Kind: "x509_certificate", Ref: "/etc/haproxy/certs/site.pem", Provenance: "filesystem", Fingerprint: f.cert.Fingerprint, Metadata: []byte(`{}`), DiscoveredAt: now})
	}); err != nil {
		t.Fatal(err)
	}
	checkLeftoverRank(t, f)
}

// checkLeftoverRank reads the file left on the closed site's host as something to delete.
func checkLeftoverRank(t *testing.T, f responseFixture) {
	t.Helper()
	tenant := f.h.tenant
	reader := seedScopedToken(t, f.h.store, tenant, "risk:read", "certs:read", "identities:read", "discovery:read", "access:read")
	status, body := secretsReq(t, f.h, http.MethodGet, "/api/v1/risk/contextual-priorities", reader, nil)
	var report struct {
		Priorities []struct {
			Severity string `json:"severity"`
			Reason   string `json:"reason"`
			Action   string `json:"recommended_action"`
		} `json:"priorities"`
	}
	if status != http.StatusOK || json.Unmarshal(body, &report) != nil {
		t.Fatalf("priorities: HTTP %d %s", status, body)
	}
	for _, row := range report.Priorities {
		if strings.Contains(row.Reason, "The file can be deleted") {
			if row.Severity != "low" || !strings.HasPrefix(row.Action, "Delete the certificate") {
				t.Fatalf("leftover file ranks %+v", row)
			}
			return
		}
	}
	t.Fatalf("no line says that the leftover file can be deleted: %s", body)
}

// A certificate that somebody only claimed for an identity was not revoked with it. While a scan
// still reads it at an address it is in service, so its warnings go on, whoever retired the identity.
func TestServedACertificateInServiceKeepsItsWarnings(t *testing.T) {
	f := setupWritableResponder(t)
	ctx, tenant, now := t.Context(), f.h.tenant, time.Now().UTC()
	identity, err := f.h.store.CreateIdentity(ctx, store.Identity{TenantID: tenant, Kind: store.KindX509Certificate, Name: responseName, OwnerID: f.ownerID})
	if err != nil {
		t.Fatal(err)
	}
	const sourceID, runID = "77777777-7777-4777-8777-00000000c513", "77777777-7777-4777-8777-00000000c514"
	const file, address = "77777777-7777-4777-8777-00000000c515", "77777777-7777-4777-8777-00000000c516"
	record := func(findingID, ref, provenance string) {
		t.Helper()
		if err := f.h.store.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
			return f.h.store.ApplyDiscoveryFindingRecordedTx(ctx, tx, store.DiscoveryFinding{ID: findingID, TenantID: tenant, RunID: runID, SourceID: sourceID,
				Kind: "x509_certificate", Ref: ref, Provenance: provenance, Fingerprint: f.cert.Fingerprint, Metadata: []byte(`{}`), DiscoveredAt: now})
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.h.store.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
		if err := f.h.store.ApplyDiscoverySourceUpsertedTx(ctx, tx, store.DiscoverySource{ID: sourceID, TenantID: tenant, Kind: "network", Name: "office network", Config: []byte(`{}`), CreatedAt: now, UpdatedAt: now}); err != nil {
			return err
		}
		return f.h.store.ApplyDiscoveryRunQueuedTx(ctx, tx, store.DiscoveryRun{ID: runID, TenantID: tenant, SourceID: sourceID, Status: "queued", RequestedBy: "test", CreatedAt: now})
	}); err != nil {
		t.Fatal(err)
	}
	record(file, "/etc/ssl/site.pem", "filesystem:/etc/ssl/site.pem")
	if err := f.h.store.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE discovery_findings SET managed_identity_id = $3, triage_status = 'managed' WHERE tenant_id = $1 AND id = $2`, tenant, file, identity.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	identity.Status = "retired"
	if err := f.h.store.UpsertIdentity(ctx, identity); err != nil {
		t.Fatal(err)
	}
	closed := func() bool {
		t.Helper()
		is, err := f.h.store.NotificationSiteClosed(ctx, tenant, "notification.expiry", []byte(`{"certificate_id":"`+f.cert.ID+`"}`))
		if err != nil {
			t.Fatal(err)
		}
		return is
	}
	if !closed() {
		t.Fatal("a certificate that is only a file of a retired identity still asks for attention")
	}
	record(address, "site.example.test:443", "network:site.example.test:443")
	if closed() {
		t.Fatal("a certificate that an address still answers with lost its warnings")
	}
}

// A warning that is still queued when the site closes is never sent.
func TestServedClosingASiteStopsItsQueuedWarnings(t *testing.T) {
	f := setupWritableResponder(t)
	identityID := closableSite(t, f)
	if _, err := f.h.srv.RunLifecycleOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	closeSite(t, f, identityID)
	if err := f.h.srv.Drain(t.Context()); err != nil {
		t.Fatal(err)
	}
	for len(f.relay.envelopes) > 0 {
		if mail := <-f.relay.envelopes; strings.Contains(mail.message, "expiring") {
			t.Fatalf("a queued expiry mail went out: %s", mail.message)
		}
	}
	if notice := f.notice(t, "expiry:"+f.cert.ID); notice.DeliveredAt != nil || !notice.SiteClosed {
		t.Fatalf("queued team warning = %s %q delivered %v", notice.Status, notice.LastError, notice.DeliveredAt)
	}
}
