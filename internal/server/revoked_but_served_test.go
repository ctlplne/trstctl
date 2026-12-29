// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// revokeServed revokes, as an operator does, the certificate that the endpoint serves
// and returns the notice that comes with the answer.
func (h *healingHost) revokeServed(reason string) string {
	h.t.Helper()
	cert, err := h.store.GetCertificateByFingerprint(h.t.Context(), h.tenant, h.served())
	if err != nil {
		h.t.Fatal(err)
	}
	token := seedScopedToken(h.t, h.store, h.tenant, "identities:write", "certs:revoke")
	code, body := secretsReqKey(h.t, h.servedHarness, http.MethodPost, "/api/v1/certificates/bulk-revoke", token,
		"revoke-"+cert.ID, map[string]any{"certificate_ids": []string{cert.ID}, "reason": reason})
	var result orchestrator.BulkRevokeResult
	if err := json.Unmarshal(body, &result); err != nil || code != http.StatusOK || result.TotalRevoked != 1 || len(result.Items) != 1 {
		h.t.Fatalf("revoke the served certificate = %d %s, %v", code, body, err)
	}
	return result.Items[0].Notice
}

func (h *healingHost) transition(path string, request map[string]any) (int, []byte) {
	h.t.Helper()
	return secretsReqKey(h.t, h.servedHarness, http.MethodPost, "/api/v1/identities/"+h.identityID+path, h.token, "transition-"+uuid.NewString(), request)
}

// planned is what the lifecycle plan says about the host's identity.
func (h *healingHost) planned() (source string, due, listed bool) {
	h.t.Helper()
	plan, err := h.srv.LifecycleAutomationPlan(h.t.Context(), h.tenant, time.Now().UTC())
	if err != nil {
		h.t.Fatal(err)
	}
	for _, item := range plan.Items {
		if item.IdentityID == h.identityID {
			return item.RenewalSource, item.Due, true
		}
	}
	return "", false, false
}

// Revoking a certificate tells clients to refuse it and changes nothing on the endpoint.
// An operator who revoked the one in service had an endpoint that every checking client
// refused, a healthy-looking plan, and a Renew that failed for good. The next lifecycle
// check replaces it, long before it would have been due.
func TestServedRevokedCertificateInServiceIsReplaced(t *testing.T) {
	host := newHealingHost(t, "revoked-in-service.test", "720h", nil, func(d *Deps) { d.LifecycleRenewBefore = time.Hour })
	ctx := t.Context()
	revoked := host.issueFirst()
	if source, due, listed := host.planned(); !listed || due || source != "not_due" {
		t.Fatalf("a fresh certificate is planned as %q, due %v, listed %v", source, due, listed)
	}
	if notice := host.revokeServed("superseded"); !strings.Contains(notice, host.dnsName) || !strings.Contains(notice, "starts its replacement") {
		t.Fatalf("the revocation answers %q, want the endpoint that still serves the certificate", notice)
	}
	if source, due, _ := host.planned(); !due || source != "revoked" {
		t.Fatalf("a revoked certificate in service is planned as %q, due %v", source, due)
	}
	if health, err := host.store.RenewalHealth(ctx, time.Now().UTC()); err != nil || health.Overdue != 1 {
		t.Fatalf("renewal health = %+v, %v; want one overdue", health, err)
	}

	before := host.hostJobs()
	if queued, err := host.srv.runLifecycleOnceAt(ctx, time.Now().UTC()); err != nil || queued != 1 {
		t.Fatalf("the next check queued %d renewals, %v", queued, err)
	}
	host.awaitHostJob("replace the revoked certificate", before)
	renewed := host.healed("replace the revoked certificate", revoked)
	if cert, err := host.store.GetCertificateByFingerprint(ctx, host.tenant, revoked); err != nil || cert.Status != "revoked" {
		t.Fatalf("the replaced certificate is %q, %v; a revocation is final", cert.Status, err)
	}
	if queued, err := host.srv.runLifecycleOnceAt(ctx, time.Now().UTC()); err != nil || queued != 0 {
		t.Fatalf("after the replacement a check queued %d renewals, %v", queued, err)
	}
	if source, due, _ := host.planned(); due || source != "not_due" {
		t.Fatalf("after the replacement the plan reads %q, due %v", source, due)
	}

	// The same through an operator's Renew, without waiting for a check.
	host.revokeServed("affiliationChanged")
	host.startRenewal("renew-a-revoked-certificate")
	host.healed("operator renews a revoked certificate", renewed)

	// The service has ended. Nothing replaces its certificate, and a renewal is refused
	// with the way to a new one instead of being accepted and failing later.
	if notice := host.revokeServed("cessationOfOperation"); !strings.Contains(notice, host.dnsName) || !strings.Contains(notice, "out of service") {
		t.Fatalf("the revocation of an ended service answers %q", notice)
	}
	if queued, err := host.srv.runLifecycleOnceAt(ctx, time.Now().UTC()); err != nil || queued != 0 {
		t.Fatalf("an ended service was queued for %d renewals, %v", queued, err)
	}
	code, body := host.transition("/transitions/preview", map[string]any{"to": "renewing"})
	if code != http.StatusOK || !strings.Contains(string(body), `"ready":false`) || !strings.Contains(string(body), "no certificate to renew") {
		t.Fatalf("preview a renewal without a certificate = %d %s", code, body)
	}
	code, body = host.transition("/transitions", map[string]any{"to": "renewing", "reason": "renew"})
	if code != http.StatusConflict || !strings.Contains(string(body), "nothing_to_renew") || !strings.Contains(string(body), "replace_identity_id") {
		t.Fatalf("renew without a certificate = %d %s", code, body)
	}
	if got := host.status(); got != "deployed" {
		t.Fatalf("the refused renewal left the identity %s", got)
	}
}

// Who revokes the identity instead of its certificate ends the renewals too, and the
// endpoint keeps the revoked certificate. The review says so and names the certificate to
// revoke instead, the report says where it still is, and its owner hears of it once when
// nobody has acted.
func TestServedRevokedIdentityInServiceIsAnnounced(t *testing.T) {
	host := newHealingHost(t, "revoked-identity.test", "720h", nil)
	ctx := t.Context()
	cert, err := host.store.GetCertificateByFingerprint(ctx, host.tenant, host.issueFirst())
	if err != nil {
		t.Fatal(err)
	}
	if setup, err := host.store.TenantSetupChecklistFor(ctx, host.tenant); err != nil || !setup.FirstWorkloadCertificate {
		t.Fatalf("with a certificate that an agent put in service, setup still asks for the first one (%v)", err)
	}
	revoke := map[string]any{"to": "revoked", "reason": "superseded"}
	if code, body := host.transition("/transitions/preview", revoke); code != http.StatusOK || !strings.Contains(string(body), "Nothing replaces the certificate") ||
		!strings.Contains(string(body), `"served_certificate_id":"`+cert.ID+`"`) {
		t.Fatalf("preview revoking the identity = %d %s", code, body)
	}
	if code, body := host.transition("/transitions", revoke); code != http.StatusOK {
		t.Fatalf("revoke the identity = %d %s", code, body)
	}
	if _, err := host.srv.outbox.DispatchOneScoped(ctx, host.srv.obHandler, orchestrator.DestinationScope{IncludePrefixes: []string{"revocation.publish"}}); err != nil {
		t.Fatal(err)
	}
	old := host.identityID
	holds := func() string {
		t.Helper()
		code, body := secretsReq(t, host.servedHarness, http.MethodGet, "/api/v1/identities/"+old+"/revocation-report", host.token, nil)
		var report struct {
			Certificates []struct {
				Destinations []struct{ Target, Now string }
			}
		}
		if err := json.Unmarshal(body, &report); err != nil || code != http.StatusOK || len(report.Certificates) != 1 || len(report.Certificates[0].Destinations) != 1 {
			t.Fatalf("revocation report = %d %s, %v", code, body, err)
		}
		return report.Certificates[0].Destinations[0].Now
	}
	if got := holds(); got != "still_deployed" {
		t.Fatalf("after the revocation the destination reads %q", got)
	}
	// inService is what Home says at once, long before the notice.
	inService := func() (named []string, total int) {
		t.Helper()
		code, body := secretsReq(t, host.servedHarness, http.MethodGet, "/api/v1/certificates/health", seedScopedToken(t, host.store, host.tenant, "certs:read"), nil)
		var health struct {
			RevokedInService []struct {
				IdentityID string `json:"identity_id"`
				Name       string
				Target     string
			} `json:"revoked_in_service"`
			Total int `json:"revoked_in_service_total"`
		}
		if err := json.Unmarshal(body, &health); err != nil || code != http.StatusOK {
			t.Fatalf("certificate health = %d %s, %v", code, body, err)
		}
		for _, row := range health.RevokedInService {
			named = append(named, row.IdentityID+" "+row.Name+" "+row.Target)
		}
		return named, health.Total
	}
	if named, total := inService(); total != 1 || len(named) != 1 || named[0] != old+" "+host.dnsName+" "+host.target.Name {
		t.Fatalf("after the revocation Home names %q, %d in all", named, total)
	}
	// deployed is what the certificate's own page says about the destination.
	deployed := func(permissions ...string) (now string, verified bool) {
		t.Helper()
		code, body := secretsReq(t, host.servedHarness, http.MethodGet, "/api/v1/certificates/"+cert.ID, seedScopedToken(t, host.store, host.tenant, permissions...), nil)
		var detail struct {
			Deployments []struct {
				Target, Now string
				Verified    bool
			}
		}
		if err := json.Unmarshal(body, &detail); err != nil || code != http.StatusOK || len(detail.Deployments) > 1 {
			t.Fatalf("certificate detail = %d %s, %v", code, body, err)
		}
		if len(detail.Deployments) == 0 {
			return "", false
		}
		if detail.Deployments[0].Target != host.target.Name {
			t.Fatalf("the certificate is said to be on %q", detail.Deployments[0].Target)
		}
		return detail.Deployments[0].Now, detail.Deployments[0].Verified
	}
	if now, verified := deployed("certs:read", "connectors:read"); now != "still_deployed" || !verified {
		t.Fatalf("the certificate's page says %q, verified %t; want the destination that still serves it", now, verified)
	}
	if now, _ := deployed("certs:read"); now != "" {
		t.Fatal("a reader without access to the destinations was told one")
	}
	sweep := func(after time.Duration) int {
		t.Helper()
		n, err := host.srv.runRevokedInServiceNoticesAt(ctx, time.Now().UTC().Add(after))
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := sweep(0); n != 0 {
		t.Fatalf("%d notices went out before anybody could act", n)
	}
	if n := sweep(25 * time.Minute); n != 1 {
		t.Fatalf("%d notices went out for one revoked identity in service", n)
	}
	host.srv.revokedInServiceUntil.Store(0) // a restarted control plane looks at the same day again
	if n := sweep(26 * time.Minute); n != 0 {
		t.Fatalf("%d more notices went out for the same revocation", n)
	}
	var payload []byte
	if err := host.store.WithTenant(ctx, host.tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT payload FROM outbox WHERE tenant_id = $1 AND destination = $2`, host.tenant, notify.DestinationRevocation).Scan(&payload)
	}); err != nil {
		t.Fatal(err)
	}
	var alert notify.Alert
	if err := json.Unmarshal(payload, &alert); err != nil || alert.Kind != notify.KindRevokedInService || alert.IdentityID != old ||
		!strings.Contains(alert.Detail, host.target.Name) || !strings.Contains(alert.Detail, "replace_identity_id") {
		t.Fatalf("the notice reads %+v, %v", alert, err)
	}

	// Another identity takes over the destination, as a replacement binding does.
	identity, err := host.store.GetIdentity(ctx, host.tenant, old)
	if err != nil {
		t.Fatal(err)
	}
	host.identityID = uuid.NewString()
	if _, err := host.srv.orch.EnsureIdentity(ctx, host.tenant, host.identityID, store.Identity{Kind: identity.Kind, Name: identity.Name, OwnerID: identity.OwnerID, Attributes: identity.Attributes}); err != nil {
		t.Fatal(err)
	}
	host.issueFirst()
	if got := holds(); got != "replaced" {
		t.Fatalf("after another identity took over the destination reads %q", got)
	}
	if now, _ := deployed("certs:read", "connectors:read"); now != "replaced" {
		t.Fatalf("after another identity took over the certificate's page says %q", now)
	}
	if named, total := inService(); total != 0 || len(named) != 0 {
		t.Fatalf("after another identity took over Home still names %q, %d in all", named, total)
	}
	now := time.Now().UTC()
	if rows, err := host.store.ListRevokedInService(ctx, host.tenant, now.Add(-time.Hour), now, 10); err != nil || len(rows) != 0 {
		t.Fatalf("after the replacement %+v still count as in service, %v", rows, err)
	}
}

// The first notice says the revocation left the service as it was. When that certificate
// then ends while the destination still presents it, nothing renews the identity, so its
// owner hears once more, with the time in UTC; and not again for the same expiry.
func TestServedRevokedCertificateThatExpiresInServiceIsAnnouncedAgain(t *testing.T) {
	host := newHealingHost(t, "expired-in-service.test", "720h", nil)
	ctx := t.Context()
	cert, err := host.store.GetCertificateByFingerprint(ctx, host.tenant, host.issueFirst())
	if err != nil {
		t.Fatal(err)
	}
	if code, body := host.transition("/transitions", map[string]any{"to": "revoked", "reason": "superseded"}); code != http.StatusOK {
		t.Fatalf("revoke the identity = %d %s", code, body)
	}
	if _, err := host.srv.outbox.DispatchOneScoped(ctx, host.srv.obHandler, orchestrator.DestinationScope{IncludePrefixes: []string{"revocation.publish"}}); err != nil {
		t.Fatal(err)
	}
	expiredAt := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	if err := host.store.WithTenant(ctx, host.tenant, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE certificates SET validity_anchor = NULL, not_before = $3::timestamptz - interval '1 day', not_after = $3::timestamptz WHERE tenant_id = $1 AND id = $2`, host.tenant, cert.ID, expiredAt)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if n, err := host.srv.runExpiredInServiceNoticesAt(ctx, now.Add(-3*time.Hour)); err != nil || n != 0 {
		t.Fatalf("a sweep before the certificate ended announced %d, %v", n, err)
	}
	host.srv.expiredInServiceUntil.Store(0)
	if n, err := host.srv.runExpiredInServiceNoticesAt(ctx, now); err != nil || n != 1 {
		t.Fatalf("a sweep after the certificate ended announced %d, %v; want one notice", n, err)
	}
	host.srv.expiredInServiceUntil.Store(0) // a restarted control plane looks at the same day again
	if n, err := host.srv.runExpiredInServiceNoticesAt(ctx, now.Add(time.Minute)); err != nil || n != 0 {
		t.Fatalf("%d more notices went out for the same expiry, %v", n, err)
	}
	var payload []byte
	if err := host.store.WithTenant(ctx, host.tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT payload FROM outbox WHERE tenant_id = $1 AND destination = $2 AND idempotency_key LIKE 'expired-in-service:%'`,
			host.tenant, notify.DestinationRevocation).Scan(&payload)
	}); err != nil {
		t.Fatal(err)
	}
	var alert notify.Alert
	if err := json.Unmarshal(payload, &alert); err != nil || alert.Kind != notify.KindRevokedInService || alert.IdentityID != host.identityID ||
		!alert.NotAfter.Equal(expiredAt) || !strings.Contains(alert.Detail, "expired at "+notify.TimeText(expiredAt)) || !strings.Contains(alert.Detail, host.target.Name) {
		t.Fatalf("the notice reads %+v, %v", alert, err)
	}
	if text := notify.FormatMessage(alert); !strings.Contains(text, "expired while still in service") || !strings.Contains(text, "not after "+notify.TimeText(expiredAt)) {
		t.Fatalf("the message reads %q", text)
	}
}

func TestRevokedInServiceNoticeNamesAFewOfMany(t *testing.T) {
	at := time.Date(2026, 12, 23, 6, 7, 0, 0, time.UTC)
	var group []store.RevokedInService
	for _, name := range []string{"a", "b", "c", "d", "e", "f", "g"} {
		group = append(group, store.RevokedInService{IdentityID: name, Name: name + ".example.test", OwnerID: "o", RevokedAt: at})
	}
	alert := revokedInServiceNotice("tenant", revokedInServiceNoticeKey(group[0]), group, store.Owner{Name: "Web"})
	if alert.Subject != "7 services" || !strings.Contains(alert.Detail, "e.example.test and 2 more still present") || strings.Contains(alert.Detail, "f.example.test") ||
		alert.OperationID != "revoked-in-service:o:2026-12-23T06:00:00Z" || alert.IdentityID != "" {
		t.Fatalf("notice of many = %+v", alert)
	}
}

// A certificate authority that refuses a renewal for longer than its job has attempts
// left the identity in renewing for good: no alert, no retry, and the certificate ran
// out. The scheduler now records the failure, alerts, and starts the renewal again after
// a wait that grows, so an outage of a day does not send a hundred alerts.
func TestServedRenewalThatUsedUpItsAttemptsIsAnnouncedAndRetried(t *testing.T) {
	host := newHealingHost(t, "used-up.test", "720h", nil, func(d *Deps) { d.LifecycleRenewBefore = time.Hour })
	ctx := t.Context()
	fingerprint := host.issueFirst()
	giveUp := func(from orchestrator.State) {
		t.Helper()
		if from != orchestrator.StateRenewing {
			if err := host.srv.orch.Transition(ctx, host.tenant, host.identityID, orchestrator.StateRenewing, "renew"); err != nil {
				t.Fatal(err)
			}
		}
		if err := host.store.WithTenant(ctx, host.tenant, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `UPDATE outbox SET status = 'failed' WHERE tenant_id = $1 AND destination = 'ca.renew' AND status IN ('pending', 'processing')`, host.tenant)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	sweep := func(after time.Duration) int {
		t.Helper()
		queued, err := host.srv.runLifecycleOnceAt(ctx, time.Now().UTC().Add(after))
		if err != nil {
			t.Fatal(err)
		}
		return queued
	}
	alerts := func() int {
		t.Helper()
		var n int
		if err := host.store.WithTenant(ctx, host.tenant, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT count(*) FROM outbox WHERE tenant_id = $1 AND destination = 'notification.renewal_failure'`, host.tenant).Scan(&n)
		}); err != nil {
			t.Fatal(err)
		}
		return n
	}

	giveUp(orchestrator.StateDeployed)
	if sweep(9 * time.Minute); host.status() != "renewing" || alerts() != 0 {
		t.Fatalf("a renewal of nine minutes is %s with %d alerts; its last attempt may still be running", host.status(), alerts())
	}
	if sweep(11 * time.Minute); host.status() != "renewal_failed" || alerts() != 1 {
		t.Fatalf("a renewal with no attempts left is %s with %d alerts, want renewal_failed and one", host.status(), alerts())
	}

	// Its certificate is now due: revoked, so due at any time of the test's clock.
	host.revokeServed("superseded")
	if queued := sweep(9 * time.Minute); queued != 0 {
		t.Fatalf("a check started %d renewals nine minutes after the first failure", queued)
	}
	if queued := sweep(11 * time.Minute); queued != 1 || host.status() != "renewing" {
		t.Fatalf("eleven minutes after the first failure a check started %d renewals, identity %s", queued, host.status())
	}
	giveUp(orchestrator.StateRenewing)
	if err := host.srv.orch.Transition(ctx, host.tenant, host.identityID, orchestrator.StateRenewalFailed, "the authority is down"); err != nil {
		t.Fatal(err)
	}
	if queued := sweep(19 * time.Minute); queued != 0 {
		t.Fatalf("a check started %d renewals nineteen minutes after the second failure", queued)
	}
	before := host.hostJobs()
	if queued := sweep(21 * time.Minute); queued != 1 {
		t.Fatalf("twenty-one minutes after the second failure a check started %d renewals", queued)
	}
	host.awaitHostJob("the authority is back", before)
	host.healed("the authority is back", fingerprint)
}

func TestFailedRenewalWaitGrowsWithinTheCertificatesLife(t *testing.T) {
	from := time.Now()
	living := func(life time.Duration) store.Certificate {
		until := from.Add(life)
		return store.Certificate{NotBefore: &from, NotAfter: &until}
	}
	for _, tc := range []struct {
		failures int
		life     time.Duration
		want     time.Duration
	}{
		{0, 90 * 24 * time.Hour, 0},
		{1, 90 * 24 * time.Hour, 10 * time.Minute},
		{2, 90 * 24 * time.Hour, 20 * time.Minute},
		{6, 90 * 24 * time.Hour, 320 * time.Minute},
		{7, 90 * 24 * time.Hour, 6 * time.Hour},
		{4000, 90 * 24 * time.Hour, 6 * time.Hour},
		{5, 24 * time.Hour, 72 * time.Minute},
		{1, 10 * time.Minute, 30 * time.Second},
	} {
		if got := failedRenewalWait(tc.failures, living(tc.life)); got != tc.want {
			t.Errorf("after %d failures of a certificate that lives %s: wait %s, want %s", tc.failures, tc.life, got, tc.want)
		}
	}
	if got := failedRenewalWait(3, store.Certificate{}); got != 40*time.Minute {
		t.Errorf("without a known lifetime: wait %s, want 40m", got)
	}
}

// The scheduler sweeps every interval. A certificate whose last third is shorter than
// that could come due and expire between two sweeps, so its due time ends the wait.
func TestServedSchedulerWakesWhenAShortCertificateIsDue(t *testing.T) {
	host := newHealingHost(t, "short-lived.test", "12m", nil, func(d *Deps) {
		d.LifecycleRenewBefore = time.Hour
		d.LifecycleInterval = 10 * time.Minute
	})
	ctx := t.Context()
	started := time.Now()
	if wait := host.srv.nextLifecycleSweep(ctx, started); wait < 9*time.Minute || wait > 10*time.Minute {
		t.Fatalf("with nothing due the scheduler waits %s, want its interval", wait)
	}
	first := host.issueFirst()
	host.startRenewal("limited-by-the-profile")
	host.healed("limited by the profile", first)
	serving := host.serving()
	due := serving.NotAfter.Add(-serving.NotAfter.Sub(serving.NotBefore) / 3)
	wait := host.srv.nextLifecycleSweep(ctx, time.Now())
	if late := time.Until(due) - wait; late > time.Second || late < -time.Second {
		t.Fatalf("the certificate is due in %s, but the scheduler waits %s", time.Until(due), wait)
	}
	if queued, err := host.srv.runLifecycleOnceAt(ctx, due); err != nil || queued != 1 {
		t.Fatalf("the check at its due time queued %d renewals, %v", queued, err)
	}
	// A sweep that has just run leaves a gap, whatever is due.
	if wait := host.srv.nextLifecycleSweep(ctx, time.Now().Add(-time.Hour)); wait != minLifecycleSweepGap {
		t.Fatalf("the shortest wait is %s, want %s", wait, minLifecycleSweepGap)
	}
}

// A script previews a transition, stores the fingerprint and sends it back. It was
// refused unless the request also named a certificate, and a stale one has to be.
func TestServedTransitionAcceptsItsPreviewsFingerprint(t *testing.T) {
	host := newHealingHost(t, "previewed.test", "720h", nil)
	host.issueFirst()
	preview := func(request map[string]any) string {
		t.Helper()
		code, body := host.transition("/transitions/preview", request)
		var plan struct {
			Fingerprint string `json:"request_fingerprint"`
			Ready       bool   `json:"ready"`
		}
		if err := json.Unmarshal(body, &plan); err != nil || code != http.StatusOK || !plan.Ready || plan.Fingerprint == "" {
			t.Fatalf("preview = %d %s, %v", code, body, err)
		}
		return plan.Fingerprint
	}
	reviewed := preview(map[string]any{"to": "renewing", "reason": "planned"})
	for _, stale := range []map[string]any{
		{"to": "renewing", "reason": "another reason", "preview_fingerprint": reviewed},
		{"to": "renewing", "reason": "planned", "preview_fingerprint": strings.Repeat("0", 64)},
	} {
		if code, body := host.transition("/transitions", stale); code != http.StatusConflict || !strings.Contains(string(body), "preview the action again") {
			t.Fatalf("a request that is not the reviewed one = %d %s", code, body)
		}
	}
	if code, body := host.transition("/transitions", map[string]any{"to": "renewing", "reason": "planned", "preview_fingerprint": reviewed}); code != http.StatusOK {
		t.Fatalf("the reviewed request = %d %s", code, body)
	}
	if got := host.status(); got != "renewing" {
		t.Fatalf("after the reviewed request the identity is %s", got)
	}
	if code, body := host.transition("/transitions/preview", map[string]any{"to": "revoked", "reason": "typed by hand"}); code != http.StatusBadRequest ||
		!strings.Contains(string(body), "cessationOfOperation") || strings.Contains(string(body), "removeFromCRL") {
		t.Fatalf("a free-form revocation reason = %d %s, want the accepted ones", code, body)
	}
}
