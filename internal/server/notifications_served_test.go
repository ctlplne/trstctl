// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/ca"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/notify"
	notifyemail "trstctl.com/trstctl/internal/notify/email"
	"trstctl.com/trstctl/internal/notify/siem"
	"trstctl.com/trstctl/internal/notify/slack"
	"trstctl.com/trstctl/internal/notify/sms"
	"trstctl.com/trstctl/internal/notify/teams"
	"trstctl.com/trstctl/internal/notify/webhook"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

func TestServedLifecycleSchedulerDispatchesExpiryWebhookNotification(t *testing.T) {
	secret := []byte("served-expiry-webhook-test-secret")
	sink := newServedWebhookSink(t, secret)
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.LifecycleAlertBefore = 7 * 24 * time.Hour
		d.NotificationChannels = []notify.Notifier{
			webhook.New(sink.URL(), secret, webhook.WithHTTPClient(sink.Client())),
		}
	})
	tok := seedScopedToken(t, h.store, h.tenant,
		"owners:read", "owners:write",
		"identities:read", "identities:write",
		"certs:read", "certs:issue",
		"notifications:read", "notifications:write",
	)

	status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/notification-routing-policies", tok, "notif-01-workspace-route", map[string]any{
		"name":             "Certificate lifecycle route",
		"scope_kind":       "workspace",
		"scope_ref":        "certificate-lifecycle",
		"default_channels": []string{"webhook"},
	})
	if status != http.StatusCreated {
		t.Fatalf("create automatic lifecycle route: status %d body %s", status, body)
	}

	status, body = secretsReq(t, h, http.MethodPost, "/api/v1/owners", tok, map[string]any{
		"kind": "workload",
		"name": "notif-01-owner",
	})
	if status != http.StatusCreated {
		t.Fatalf("create owner: status %d body %s", status, body)
	}
	var owner struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body, &owner); err != nil {
		t.Fatalf("decode owner: %v", err)
	}

	const name = "notif-01-expiring.served.test"
	status, body = secretsReq(t, h, http.MethodPost, "/api/v1/identities", tok, map[string]any{
		"kind":     "x509_certificate",
		"name":     name,
		"owner_id": owner.ID,
	})
	if status != http.StatusCreated {
		t.Fatalf("create identity: status %d body %s", status, body)
	}
	var ident struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body, &ident); err != nil {
		t.Fatalf("decode identity: %v", err)
	}

	// Notification timing needs a genuinely short-lived certificate. This is
	// a source fixture using the real UDS signer and event recording, not a
	// claim that the identity transition API exposes a three-day TTL setting.
	key, err := crypto.GenerateHostSubjectKey(name, []string{name})
	if err != nil {
		t.Fatal(err)
	}
	defer key.Destroy()
	issued, err := h.srv.issueLeafWithValidity(t.Context(), key.CSRDER, 72*time.Hour, crypto.LeafProfile{ClampTTLToIssuer: true})
	if err != nil {
		t.Fatal(err)
	}
	info, err := certinfo.Inspect(issued.DER)
	if err != nil {
		t.Fatal(err)
	}
	notAfter := info.NotAfter
	cert, err := h.srv.orch.RecordCertificate(t.Context(), h.tenant, store.Certificate{
		OwnerID: &owner.ID, Subject: info.Subject, SANs: info.DNSNames, Issuer: info.Issuer,
		Serial: info.SerialNumber, Fingerprint: info.SHA256Fingerprint, KeyAlgorithm: info.KeyAlgorithm,
		Source: "issued", CertificateDER: issued.DER, NotBefore: &info.NotBefore, NotAfter: &info.NotAfter,
		ValidityAnchor: &issued.ValidityAnchor,
	})
	if err != nil {
		t.Fatalf("record signed near-expiry certificate: %v", err)
	}

	queued, err := h.srv.RunLifecycleOnce(t.Context())
	if err != nil {
		t.Fatalf("run lifecycle scheduler: %v", err)
	}
	if queued != 0 {
		t.Fatalf("renewals queued = %d, want 0; this test only enables expiry alerting", queued)
	}
	if err := h.srv.Drain(t.Context()); err != nil {
		t.Fatalf("drain notification outbox: %v", err)
	}

	alert := sink.LastAlert()
	if sink.Accepted() != 1 {
		t.Fatalf("webhook accepted %d expiry notifications, want 1", sink.Accepted())
	}
	if alert.Kind != notify.KindCertificateExpiry || alert.TenantID != h.tenant || alert.CertificateID != cert.ID || alert.Subject != cert.Subject || alert.Serial != cert.Serial {
		t.Fatalf("bad webhook alert: %+v, cert=%+v", alert, cert)
	}
	if !alert.NotAfter.Equal(notAfter) {
		t.Fatalf("alert not_after = %s, want %s", alert.NotAfter.Format(time.RFC3339), notAfter.Format(time.RFC3339))
	}
	got, err := h.store.GetCertificate(t.Context(), h.tenant, cert.ID)
	if err != nil {
		t.Fatalf("reload cert: %v", err)
	}
	if got.AlertedAt == nil {
		t.Fatal("certificate was not stamped alerted_at after served expiry notification enqueue")
	}
	var outboxStatus string
	if err := h.store.SystemPool().QueryRow(t.Context(),
		`SELECT status
		   FROM outbox
		  WHERE tenant_id = $1
		    AND destination = $2
		    AND idempotency_key = $3`,
		h.tenant, notify.DestinationExpiry, "expiry:"+cert.ID).Scan(&outboxStatus); err != nil {
		t.Fatalf("load notification outbox row: %v", err)
	}
	if outboxStatus != "delivered" {
		t.Fatalf("notification outbox status = %q, want delivered", outboxStatus)
	}
	if !h.hasEvent(t, "certificate.expiring") {
		t.Fatal("missing certificate.expiring event")
	}
}

func TestServedMultiChannelAlertingCAPOBS05(t *testing.T) {
	httpSink := newMultiChannelHTTPSink(t)
	emailSink := &capturingEmailSender{}
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.LifecycleAlertBefore = 7 * 24 * time.Hour
		d.NotificationChannels = []notify.Notifier{
			notifyemail.New("smtp.example:587", "alerts@example.test", []string{"oncall@example.test"}, notifyemail.WithSender(emailSink)),
			slack.New(httpSink.URL("/slack"), slack.WithHTTPClient(httpSink.Client())),
			teams.New(httpSink.URL("/teams"), teams.WithHTTPClient(httpSink.Client())),
			sms.New(httpSink.URL("/sms"), "trstctl", []string{"+15550100"}, []byte("sms-token"), sms.WithHTTPClient(httpSink.Client())),
			siem.New(httpSink.URL("/siem"), []byte("siem-token"), siem.WithHTTPClient(httpSink.Client())),
		}
	})
	tok := seedScopedToken(t, h.store, h.tenant,
		"owners:read", "owners:write",
		"identities:read", "identities:write",
		"certs:read", "certs:issue",
		"notifications:read",
	)

	cert := seedNearExpiryNotificationCertificate(t, h, tok, "cap-obs-05-multichannel.served.test")
	if _, err := h.srv.RunLifecycleOnce(t.Context()); err != nil {
		t.Fatalf("run lifecycle scheduler: %v", err)
	}
	if err := h.srv.Drain(t.Context()); err != nil {
		t.Fatalf("drain notification outbox: %v", err)
	}

	if emailSink.deliveries() != 1 {
		t.Fatalf("email deliveries = %d, want 1", emailSink.deliveries())
	}
	for _, path := range []string{"/slack", "/teams", "/sms", "/siem"} {
		if got := httpSink.Count(path); got != 1 {
			t.Fatalf("%s deliveries = %d, want 1", path, got)
		}
	}
	var outboxStatus string
	if err := h.store.SystemPool().QueryRow(t.Context(),
		`SELECT status
		   FROM outbox
		  WHERE tenant_id = $1
		    AND destination = $2
		    AND idempotency_key = $3`,
		h.tenant, notify.DestinationExpiry, "expiry:"+cert.ID).Scan(&outboxStatus); err != nil {
		t.Fatalf("load notification outbox row: %v", err)
	}
	if outboxStatus != "delivered" {
		t.Fatalf("notification outbox status = %q, want delivered", outboxStatus)
	}

	status, body := secretsReq(t, h, http.MethodGet, "/api/v1/notification-channels", tok, nil)
	if status != http.StatusOK {
		t.Fatalf("list notification channels: status %d body %s", status, body)
	}
	var channels struct {
		Items []struct {
			ID         string `json:"id"`
			Configured bool   `json:"configured"`
		} `json:"items"`
	}
	if err := json.Unmarshal(body, &channels); err != nil {
		t.Fatalf("decode channel catalog: %v", err)
	}
	configured := map[string]bool{}
	for _, item := range channels.Items {
		if item.Configured {
			configured[item.ID] = true
		}
	}
	for _, want := range []string{"email", "slack", "msteams", "sms", "siem"} {
		if !configured[want] {
			t.Fatalf("configured channel catalog = %#v, missing %q", configured, want)
		}
	}
}

func TestNotificationFanoutReceiptsSurvivePartialRetryAndOutboxAckCrash(t *testing.T) {
	good := &namedFlakyNotificationChannel{name: "slack"}
	bad := &namedFlakyNotificationChannel{name: "webhook", err: errors.New("receiver unavailable")}
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.NotificationChannels = []notify.Notifier{good, bad}
	})
	alert, err := json.Marshal(notify.Alert{
		Kind: notify.KindUnexpectedIssuance, TenantID: h.tenant,
		Subject: "fanout-receipt.served.test", Severity: notify.AlertSeverityCritical,
	})
	if err != nil {
		t.Fatalf("marshal alert: %v", err)
	}
	const key = "notification-receipt-partial-1"
	if err := h.store.WithTenant(t.Context(), h.tenant, func(tx pgx.Tx) error {
		_, err := h.srv.outbox.Enqueue(t.Context(), tx, orchestrator.Entry{
			TenantID: h.tenant, Destination: notify.DestinationCTLog,
			IdempotencyKey: key, Payload: alert,
		})
		return err
	}); err != nil {
		t.Fatalf("enqueue fan-out alert: %v", err)
	}
	if err := h.srv.Drain(t.Context()); err != nil {
		t.Fatalf("drain partial fan-out: %v", err)
	}
	if good.deliveries() != 1 || bad.deliveries() != 0 {
		t.Fatalf("first fan-out good=%d bad=%d, want 1/0", good.deliveries(), bad.deliveries())
	}

	bad.setError(nil)
	forceNotificationOutboxPending(t, h, key)
	if err := h.srv.Drain(t.Context()); err != nil {
		t.Fatalf("drain recovered fan-out: %v", err)
	}
	if good.deliveries() != 1 || bad.deliveries() != 1 {
		t.Fatalf("retry fan-out good=%d bad=%d, want 1/1", good.deliveries(), bad.deliveries())
	}
	var receipts int
	if err := h.store.WithTenant(t.Context(), h.tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(t.Context(),
			`SELECT count(*) FROM notification_delivery_receipts WHERE tenant_id = $1`,
			h.tenant).Scan(&receipts)
	}); err != nil {
		t.Fatalf("count delivery receipts: %v", err)
	}
	if receipts != 2 {
		t.Fatalf("delivery receipts = %d, want 2", receipts)
	}

	// Simulate process death after both receipt projections but before the generic
	// outbox ACK by putting the same envelope back in the pending queue.
	forceNotificationOutboxPending(t, h, key)
	if err := h.srv.Drain(t.Context()); err != nil {
		t.Fatalf("drain crash replay: %v", err)
	}
	if good.deliveries() != 1 || bad.deliveries() != 1 {
		t.Fatalf("crash replay resent a successful channel: good=%d bad=%d", good.deliveries(), bad.deliveries())
	}
}

func forceNotificationOutboxPending(t *testing.T, h *servedHarness, key string) {
	t.Helper()
	if err := h.store.WithTenant(t.Context(), h.tenant, func(tx pgx.Tx) error {
		_, err := tx.Exec(t.Context(),
			`UPDATE outbox
			    SET status = 'pending', next_attempt_at = now(), delivered_at = NULL,
			        worker_id = NULL, lease_until = NULL
			  WHERE tenant_id = $1 AND idempotency_key = $2`, h.tenant, key)
		return err
	}); err != nil {
		t.Fatalf("force notification outbox pending: %v", err)
	}
}

func TestServedNotificationRoutingPolicyAuthoringAndChannelTestDESIGN003(t *testing.T) {
	httpSink := newMultiChannelHTTPSink(t)
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.NotificationChannels = []notify.Notifier{
			slack.New(httpSink.URL("/slack"), slack.WithHTTPClient(httpSink.Client())),
			webhook.New(httpSink.URL("/webhook"), []byte("webhook-test-secret"), webhook.WithHTTPClient(httpSink.Client())),
		}
	})
	tok := seedScopedToken(t, h.store, h.tenant, "notifications:read", "notifications:write")
	eventHeadBeforePreview, err := h.log.LastSequence(t.Context())
	if err != nil {
		t.Fatalf("read event head before notification policy preview: %v", err)
	}
	previewRequest := map[string]any{
		"name":       "Expiry escalation",
		"scope_kind": "workspace",
		"scope_ref":  "certificate-lifecycle",
		"channels_by_severity": map[string][]string{
			"critical": {"slack", "webhook"},
			"warning":  {"slack"},
		},
		"default_channels":        []string{"webhook"},
		"owner_ref":               "team/platform-security",
		"owner_email":             "platform-security@example.test",
		"digest_interval_seconds": 43200,
		"digest_timezone":         "UTC",
	}
	status, body := secretsReq(t, h, http.MethodPost, "/api/v1/notification-routing-policies/preview", tok, previewRequest)
	if status != http.StatusOK {
		t.Fatalf("preview notification routing policy: status %d body %s", status, body)
	}
	var draftPreview struct {
		Capability             string              `json:"capability"`
		Operation              string              `json:"operation"`
		Ready                  bool                `json:"ready"`
		EffectFree             bool                `json:"effect_free"`
		RequestFingerprint     string              `json:"request_fingerprint"`
		Name                   string              `json:"name"`
		ScopeKind              string              `json:"scope_kind"`
		ScopeRef               string              `json:"scope_ref"`
		ChannelsBySeverity     map[string][]string `json:"channels_by_severity"`
		DefaultChannels        []string            `json:"default_channels"`
		MissingChannels        []string            `json:"missing_channels"`
		PreviewWrites          []string            `json:"preview_writes"`
		PreviewExternalEffects []string            `json:"preview_external_effects"`
		ExecuteWrites          []string            `json:"execute_writes"`
		RecoverySteps          []string            `json:"recovery_steps"`
		VerificationSteps      []string            `json:"verification_steps"`
	}
	if err := json.Unmarshal(body, &draftPreview); err != nil {
		t.Fatalf("decode notification policy preview: %v (%s)", err, body)
	}
	if draftPreview.Capability != "F29" || draftPreview.Operation != "save_notification_routing_policy" || !draftPreview.Ready || !draftPreview.EffectFree {
		t.Fatalf("bad notification policy preview envelope: %+v", draftPreview)
	}
	if draftPreview.RequestFingerprint == "" || draftPreview.Name != "Expiry escalation" || draftPreview.ScopeKind != "workspace" || draftPreview.ScopeRef != "certificate-lifecycle" {
		t.Fatalf("notification policy preview does not bind the normalized draft: %+v", draftPreview)
	}
	if len(draftPreview.MissingChannels) != 0 || len(draftPreview.PreviewWrites) != 0 || len(draftPreview.PreviewExternalEffects) != 0 || len(draftPreview.ExecuteWrites) == 0 || len(draftPreview.RecoverySteps) == 0 || len(draftPreview.VerificationSteps) == 0 {
		t.Fatalf("notification policy preview effect/recovery contract incomplete: %+v", draftPreview)
	}
	if eventHeadAfterPreview, headErr := h.log.LastSequence(t.Context()); headErr != nil || eventHeadAfterPreview != eventHeadBeforePreview {
		t.Fatalf("notification policy preview changed event head: before=%d after=%d err=%v", eventHeadBeforePreview, eventHeadAfterPreview, headErr)
	}

	blockedRequest := map[string]any{
		"name":                 "Unconfigured incident route",
		"scope_kind":           "global",
		"channels_by_severity": map[string][]string{"critical": {"pagerduty"}},
		"default_channels":     []string{},
	}
	status, body = secretsReq(t, h, http.MethodPost, "/api/v1/notification-routing-policies/preview", tok, blockedRequest)
	if status != http.StatusOK || !strings.Contains(string(body), `"ready":false`) || !strings.Contains(string(body), `"missing_channels":["pagerduty"]`) {
		t.Fatalf("unconfigured notification channel must block draft preview: status %d body %s", status, body)
	}
	status, body = secretsReqKey(t, h, http.MethodPost, "/api/v1/notification-routing-policies", tok, "design-003-blocked-policy-create", blockedRequest)
	if status != http.StatusConflict || !strings.Contains(string(body), "configure and enable every requested notification channel") {
		t.Fatalf("save must recheck current channel readiness after preview: status %d body %s", status, body)
	}
	if eventHeadAfterBlockedSave, headErr := h.log.LastSequence(t.Context()); headErr != nil || eventHeadAfterBlockedSave != eventHeadBeforePreview {
		t.Fatalf("blocked notification policy save changed event head: before=%d after=%d err=%v", eventHeadBeforePreview, eventHeadAfterBlockedSave, headErr)
	}

	status, body = secretsReq(t, h, http.MethodGet, "/api/v1/notification-routing-preview?workspace=certificate-lifecycle&severity=critical", tok, nil)
	if status != http.StatusOK || !strings.Contains(string(body), `"effective_channels":[]`) || !strings.Contains(string(body), `"missing_channels":[]`) {
		t.Fatalf("empty routing preview must return arrays the console can render: status %d body %s", status, body)
	}

	status, body = secretsReqKey(t, h, http.MethodPost, "/api/v1/notification-routing-policies", tok, "design-003-policy-create", map[string]any{
		"name":       "Expiry escalation",
		"scope_kind": "workspace",
		"scope_ref":  "certificate-lifecycle",
		"channels_by_severity": map[string][]string{
			"critical": {"slack", "webhook"},
			"warning":  {"slack"},
		},
		"default_channels":        []string{"webhook"},
		"owner_ref":               "team/platform-security",
		"owner_email":             "platform-security@example.test",
		"digest_interval_seconds": 43200,
		"digest_timezone":         "UTC",
	})
	if status != http.StatusCreated {
		t.Fatalf("create notification routing policy: status %d body %s", status, body)
	}
	var created struct {
		ID                 string              `json:"id"`
		Name               string              `json:"name"`
		ScopeKind          string              `json:"scope_kind"`
		ScopeRef           string              `json:"scope_ref"`
		ChannelsBySeverity map[string][]string `json:"channels_by_severity"`
		DefaultChannels    []string            `json:"default_channels"`
		OwnerEmail         string              `json:"owner_email"`
		DigestPreview      struct {
			IntervalSeconds int    `json:"interval_seconds"`
			Timezone        string `json:"timezone"`
			NextRunAt       string `json:"next_run_at"`
		} `json:"digest_preview"`
	}
	if err := json.Unmarshal(body, &created); err != nil {
		t.Fatalf("decode created policy: %v (%s)", err, body)
	}
	if created.ID == "" || created.Name != "Expiry escalation" || created.ScopeKind != "workspace" || created.ScopeRef != "certificate-lifecycle" || created.OwnerEmail != "platform-security@example.test" {
		t.Fatalf("bad created policy: %+v", created)
	}
	if got := created.ChannelsBySeverity["critical"]; len(got) != 2 || got[0] != "slack" || got[1] != "webhook" {
		t.Fatalf("critical routes = %#v, want slack + webhook", got)
	}
	if len(created.DefaultChannels) != 1 || created.DefaultChannels[0] != "webhook" {
		t.Fatalf("default routes = %#v, want webhook", created.DefaultChannels)
	}
	if created.DigestPreview.IntervalSeconds != 43200 || created.DigestPreview.Timezone != "UTC" || created.DigestPreview.NextRunAt == "" {
		t.Fatalf("bad digest preview: %+v", created.DigestPreview)
	}

	status, body = secretsReq(t, h, http.MethodGet, "/api/v1/notification-routing-policies", tok, nil)
	if status != http.StatusOK {
		t.Fatalf("list notification routing policies: status %d body %s", status, body)
	}
	if !strings.Contains(string(body), "Expiry escalation") || !strings.Contains(string(body), "platform-security@example.test") {
		t.Fatalf("policy list did not show authored policy: %s", body)
	}

	status, body = secretsReq(t, h, http.MethodGet, "/api/v1/notification-routing-preview?workspace=certificate-lifecycle&severity=critical", tok, nil)
	if status != http.StatusOK || !strings.Contains(string(body), `"scope_kind":"workspace"`) || !strings.Contains(string(body), `"delivery_ready":true`) {
		t.Fatalf("preview effective lifecycle route: status %d body %s", status, body)
	}

	const rawSlackSecretRef = "secret://notifications/slack/raw-webhook-url"
	status, body = secretsReqKey(t, h, http.MethodPost, "/api/v1/notification-channels/slack/test", tok, "design-003-slack-test", map[string]any{
		"subject":           "design-003 slack",
		"severity":          "critical",
		"detail":            "routing policy channel test",
		"routing_policy_id": created.ID,
		"credential_ref":    rawSlackSecretRef,
	})
	if status != http.StatusAccepted {
		t.Fatalf("test slack channel: status %d body %s", status, body)
	}
	if strings.Contains(string(body), rawSlackSecretRef) || !strings.Contains(string(body), `"credential_ref":"redacted"`) {
		t.Fatalf("channel test response leaked or failed to redact credential ref: %s", body)
	}
	if err := h.srv.Drain(t.Context()); err != nil {
		t.Fatalf("drain slack channel test: %v", err)
	}
	if got := httpSink.Count("/slack"); got != 1 {
		t.Fatalf("slack test deliveries = %d, want 1", got)
	}
	if got := httpSink.Count("/webhook"); got != 0 {
		t.Fatalf("webhook deliveries after slack test = %d, want 0", got)
	}

	const rawWebhookSecretRef = "secret://notifications/webhook/hmac-key"
	status, body = secretsReqKey(t, h, http.MethodPost, "/api/v1/notification-channels/webhook/test", tok, "design-003-webhook-test", map[string]any{
		"subject":        "design-003 webhook",
		"severity":       "warning",
		"credential_ref": rawWebhookSecretRef,
	})
	if status != http.StatusAccepted {
		t.Fatalf("test webhook channel: status %d body %s", status, body)
	}
	if strings.Contains(string(body), rawWebhookSecretRef) {
		t.Fatalf("webhook test response leaked credential ref: %s", body)
	}
	if err := h.srv.Drain(t.Context()); err != nil {
		t.Fatalf("drain webhook channel test: %v", err)
	}
	if got := httpSink.Count("/webhook"); got != 1 {
		t.Fatalf("webhook test deliveries = %d, want 1", got)
	}
	if !h.hasEvent(t, "notification.routing_policy.upserted") {
		t.Fatal("missing notification.routing_policy.upserted event")
	}
}

func TestNotificationChannelTestDurablyRejectsCallerDriftAndCannotReuseAnotherOutboxCommand(t *testing.T) {
	channel := &flakyNotificationChannel{}
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.NotificationChannels = []notify.Notifier{channel}
	})
	firstToken := seedScopedTokenSubject(t, h.store, h.tenant, "notification-operator-a", "notifications:read", "notifications:write")
	secondToken := seedScopedTokenSubject(t, h.store, h.tenant, "notification-operator-b", "notifications:read", "notifications:write")
	const rawKey = "notification-cross-subsystem-key"

	// This is the historical collision: the raw key already belongs to a
	// different subsystem. Notification tests now use a namespaced receiver key
	// and retain their authenticated command digest in the payload.
	if err := h.store.WithTenant(context.Background(), h.tenant, func(tx pgx.Tx) error {
		_, err := h.srv.outbox.Enqueue(context.Background(), tx, orchestrator.Entry{
			TenantID: h.tenant, Destination: ca.DestinationExternalCAIssue,
			IdempotencyKey: rawKey, Payload: []byte(`{"authority_id":"unrelated"}`),
		})
		return err
	}); err != nil {
		t.Fatalf("seed unrelated outbox command: %v", err)
	}
	body := map[string]any{"subject": "durable channel test", "severity": "critical"}
	status, firstResponse := secretsReqKey(t, h, http.MethodPost, "/api/v1/notification-channels/email/test", firstToken, rawKey, body)
	if status != http.StatusAccepted {
		t.Fatalf("notification test beside unrelated raw key = %d body=%s, want 202", status, firstResponse)
	}
	if err := h.srv.Drain(t.Context()); err != nil {
		t.Fatalf("deliver initial notification test: %v", err)
	}
	if channel.deliveries() != 1 {
		t.Fatalf("initial notification receiver calls = %d, want 1", channel.deliveries())
	}
	var notificationRows int
	if err := h.store.WithTenant(context.Background(), h.tenant, func(tx pgx.Tx) error {
		if err := tx.QueryRow(context.Background(),
			`SELECT count(*) FROM outbox
			  WHERE tenant_id = $1 AND destination = 'notification.test'
			    AND idempotency_key LIKE 'notification.test:%'`, h.tenant).Scan(&notificationRows); err != nil {
			return err
		}
		if _, err := tx.Exec(context.Background(),
			`DELETE FROM idempotency_keys WHERE tenant_id = $1 AND key = $2`, h.tenant, rawKey); err != nil {
			return err
		}
		_, err := tx.Exec(context.Background(),
			`DELETE FROM outbox
			  WHERE tenant_id = $1 AND destination = 'notification.test'
			    AND idempotency_key LIKE 'notification.test:%'`, h.tenant)
		return err
	}); err != nil {
		t.Fatalf("inspect notification intent / expire API and outbox caches: %v", err)
	}
	if notificationRows != 1 {
		t.Fatalf("namespaced notification rows = %d, want 1", notificationRows)
	}
	h.srv.notifications.Close()
	status, replayBody := secretsReqKey(t, h, http.MethodPost, "/api/v1/notification-channels/email/test", firstToken, rawKey, body)
	if status != http.StatusAccepted {
		t.Fatalf("exact replay after response GC and channel removal = %d body=%s, want 202", status, replayBody)
	}
	if !bytes.Equal(replayBody, firstResponse) {
		t.Fatalf("exact replay body changed after GC: first=%s replay=%s", firstResponse, replayBody)
	}
	if err := h.store.WithTenant(context.Background(), h.tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(context.Background(),
			`SELECT count(*) FROM outbox
			  WHERE tenant_id = $1 AND destination = 'notification.test'`, h.tenant).Scan(&notificationRows)
	}); err != nil {
		t.Fatalf("count post-GC replay outbox: %v", err)
	}
	if notificationRows != 0 {
		t.Fatalf("exact post-GC replay recreated %d notification outbox rows", notificationRows)
	}
	if err := h.store.WithTenant(context.Background(), h.tenant, func(tx pgx.Tx) error {
		_, err := tx.Exec(context.Background(),
			`DELETE FROM idempotency_keys WHERE tenant_id = $1 AND key = $2`, h.tenant, rawKey)
		return err
	}); err != nil {
		t.Fatalf("expire replayed notification response: %v", err)
	}

	status, conflictBody := secretsReqKey(t, h, http.MethodPost, "/api/v1/notification-channels/email/test", secondToken, rawKey, body)
	if status != http.StatusConflict {
		t.Fatalf("changed caller after response GC = %d body=%s, want 409", status, conflictBody)
	}
	if channel.deliveries() != 1 {
		t.Fatalf("changed caller reached notification receiver %d times", channel.deliveries())
	}
	status, originalReplay := secretsReqKey(t, h, http.MethodPost, "/api/v1/notification-channels/email/test", firstToken, rawKey, body)
	if status != http.StatusAccepted || !bytes.Equal(originalReplay, firstResponse) {
		t.Fatalf("changed caller poisoned legitimate replay: status=%d first=%s replay=%s", status, firstResponse, originalReplay)
	}
	if err := h.store.WithTenant(context.Background(), h.tenant, func(tx pgx.Tx) error {
		_, err := tx.Exec(context.Background(),
			`DELETE FROM idempotency_keys WHERE tenant_id = $1 AND key = $2`, h.tenant, rawKey)
		return err
	}); err != nil {
		t.Fatalf("expire second replayed notification response: %v", err)
	}
	changedBody := map[string]any{"subject": "changed durable channel test", "severity": "critical"}
	status, conflictBody = secretsReqKey(t, h, http.MethodPost, "/api/v1/notification-channels/email/test", firstToken, rawKey, changedBody)
	if status != http.StatusConflict {
		t.Fatalf("changed body after response GC = %d body=%s, want 409", status, conflictBody)
	}
	status, originalReplay = secretsReqKey(t, h, http.MethodPost, "/api/v1/notification-channels/email/test", firstToken, rawKey, body)
	if status != http.StatusAccepted || !bytes.Equal(originalReplay, firstResponse) {
		t.Fatalf("changed body poisoned legitimate replay: status=%d first=%s replay=%s", status, firstResponse, originalReplay)
	}
	if channel.deliveries() != 1 {
		t.Fatalf("caller/body drift reached notification receiver %d times", channel.deliveries())
	}
}

func TestServedTenantNotificationChannelLifecycleTRACE007(t *testing.T) {
	httpSink := newMultiChannelHTTPSink(t)
	var seal integrationCredentialResolver
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		seal = integrationCredentialResolver{store: d.Store, kek: d.KEK, crypto: d.TenantCrypto}
	})
	resolver := notify.NewStoreChannelResolver(h.store)
	// The served resolver opens each channel's sealed endpoint with the tenant
	// seal (C0294); this injected resolver needs the same opener.
	resolver.SetEndpointOpener(seal)
	// The public URI is the product-facing contract. Only this injected test
	// client maps it to the owned local sink; no external DNS or network call occurs.
	resolver.SetHTTPClient(&http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Hostname() != "notifications.example.test" {
			return nil, errors.New("unexpected tenant notification test host")
		}
		localURL, err := url.Parse(httpSink.URL(req.URL.Path))
		if err != nil {
			return nil, err
		}
		local := req.Clone(req.Context())
		local.URL = localURL
		local.Host = localURL.Host
		return httpSink.Client().Do(local)
	})})
	h.srv.notifications.SetChannelResolver(resolver)
	tok := seedScopedToken(t, h.store, h.tenant, "notifications:read", "notifications:write", "secrets:read")

	const rawCredentialRef = "secret://notifications/webhook/hmac-key"
	// This lifecycle configures a stored credential; its author can read it.
	status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/notification-channels", tok, "trace-007-channel-create", map[string]any{
		"id":             "webhook",
		"channel_type":   "webhook",
		"label":          "Tenant webhook",
		"endpoint_url":   "https://notifications.example.test/tenant-webhook",
		"credential_ref": rawCredentialRef,
		"enabled":        true,
	})
	if status != http.StatusCreated {
		t.Fatalf("create tenant notification channel: status %d body %s", status, body)
	}
	if strings.Contains(string(body), rawCredentialRef) {
		t.Fatalf("channel create response leaked credential ref: %s", body)
	}
	var created struct {
		ID             string `json:"id"`
		ChannelType    string `json:"channel_type"`
		Configured     bool   `json:"configured"`
		CredentialRef  string `json:"credential_ref"`
		SecretHandling string `json:"secret_handling"`
	}
	if err := json.Unmarshal(body, &created); err != nil {
		t.Fatalf("decode created channel: %v (%s)", err, body)
	}
	if created.ID != "webhook" || created.ChannelType != "webhook" || !created.Configured || created.CredentialRef != "redacted" || created.SecretHandling == "" {
		t.Fatalf("bad created channel response: %+v", created)
	}

	status, body = secretsReq(t, h, http.MethodGet, "/api/v1/notification-channels", tok, nil)
	if status != http.StatusOK {
		t.Fatalf("list tenant notification channels: status %d body %s", status, body)
	}
	if strings.Contains(string(body), rawCredentialRef) || !strings.Contains(string(body), "Tenant webhook") {
		t.Fatalf("channel list leaked credential ref or omitted tenant channel: %s", body)
	}

	status, body = secretsReqKey(t, h, http.MethodPost, "/api/v1/notification-channels/webhook/test", tok, "trace-007-channel-test", map[string]any{
		"subject":  "TRACE-007 tenant-authored webhook",
		"severity": "critical",
	})
	if status != http.StatusAccepted {
		t.Fatalf("test tenant notification channel: status %d body %s", status, body)
	}
	if strings.Contains(string(body), rawCredentialRef) {
		t.Fatalf("channel test response leaked credential ref: %s", body)
	}
	if err := h.srv.Drain(t.Context()); err != nil {
		t.Fatalf("drain tenant notification channel test: %v", err)
	}
	if got := httpSink.Count("/tenant-webhook"); got != 1 {
		t.Fatalf("tenant-authored webhook deliveries = %d, want 1", got)
	}
	if !h.hasEvent(t, "notification.channel.upserted") {
		t.Fatal("missing notification.channel.upserted event")
	}
}

func TestServedTenantNotificationChannelRejectsUndeliverableEndpointBeforeEvent(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {})
	tok := seedScopedToken(t, h.store, h.tenant, "notifications:read", "notifications:write")
	lastEvent := func() uint64 {
		t.Helper()
		seq, err := h.log.LastSequence(t.Context())
		if err != nil {
			t.Fatalf("event head: %v", err)
		}
		return seq
	}
	initial := lastEvent()
	for _, tc := range []struct {
		name, channel, endpoint string
	}{
		{"private webhook", "webhook", "https://127.0.0.1:19995/qa-alert"},
		{"plain HTTP Slack", "slack", "http://example.com/alerts"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/notification-channels", tok, "qa-endpoint-refuse-"+tc.channel, map[string]any{
				"id": tc.channel, "channel_type": tc.channel, "endpoint_url": tc.endpoint, "enabled": true,
			})
			if status != http.StatusBadRequest || !strings.Contains(string(body), "public HTTPS") {
				t.Fatalf("unsafe channel = %d %s, want 400 public HTTPS", status, body)
			}
		})
	}
	if got := lastEvent(); got != initial {
		t.Fatalf("unsafe create appended event: %d -> %d", initial, got)
	}
	status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/notification-channels", tok, "qa-endpoint-public-create", map[string]any{
		"id": "webhook", "channel_type": "webhook", "endpoint_url": "https://notify.example.com/qa-alert", "enabled": true,
	})
	if status != http.StatusCreated {
		t.Fatalf("public HTTPS create = %d %s", status, body)
	}
	configuredHead := lastEvent()
	status, body = secretsReqKey(t, h, http.MethodPut, "/api/v1/notification-channels/webhook", tok, "qa-endpoint-private-replace", map[string]any{
		"channel_type": "webhook", "endpoint_url": "https://127.0.0.1:19995/qa-alert", "enabled": true,
	})
	if status != http.StatusBadRequest || !strings.Contains(string(body), "public HTTPS") {
		t.Fatalf("unsafe replacement = %d %s, want 400 public HTTPS", status, body)
	}
	if got := lastEvent(); got != configuredHead {
		t.Fatalf("unsafe replace appended event: %d -> %d", configuredHead, got)
	}
}

func TestServedExpiryEscalatesToOwnerAndApproversCAPLIFE04(t *testing.T) {
	secret := []byte("served-expiry-escalation-test-secret")
	sink := newServedWebhookSink(t, secret)
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.LifecycleAlertBefore = 7 * 24 * time.Hour
		d.NotificationChannels = []notify.Notifier{
			webhook.New(sink.URL(), secret, webhook.WithHTTPClient(sink.Client())),
		}
	})
	tok := seedScopedToken(t, h.store, h.tenant,
		"owners:read", "owners:write",
		"identities:read", "identities:write",
		"certs:read", "certs:issue",
		"notifications:read",
	)

	if _, err := h.srv.orch.UpsertTenantMember(t.Context(), h.tenant, store.TenantMember{
		Subject: "ra-one@example.test", DisplayName: "RA One", Email: "ra-one@example.test",
		Roles: []string{"operator"}, Source: "test",
	}); err != nil {
		t.Fatalf("seed operator approver: %v", err)
	}
	if _, err := h.srv.orch.UpsertTenantMember(t.Context(), h.tenant, store.TenantMember{
		Subject: "ra-two@example.test", DisplayName: "RA Two", Email: "ra-two@example.test",
		Roles: []string{"admin"}, Source: "test",
	}); err != nil {
		t.Fatalf("seed admin approver: %v", err)
	}

	status, body := secretsReq(t, h, http.MethodPost, "/api/v1/owners", tok, map[string]any{
		"kind":  "team",
		"name":  "Payments owners",
		"email": "payments-owner@example.test",
	})
	if status != http.StatusCreated {
		t.Fatalf("create owner: status %d body %s", status, body)
	}
	var owner struct {
		ID    string `json:"id"`
		Name  string `json:"name"`
		Email string `json:"email"`
	}
	if err := json.Unmarshal(body, &owner); err != nil {
		t.Fatalf("decode owner: %v", err)
	}

	const name = "cap-life-04-expiring.served.test"
	status, body = secretsReq(t, h, http.MethodPost, "/api/v1/identities", tok, map[string]any{
		"kind":     "x509_certificate",
		"name":     name,
		"owner_id": owner.ID,
	})
	if status != http.StatusCreated {
		t.Fatalf("create identity: status %d body %s", status, body)
	}
	var ident struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body, &ident); err != nil {
		t.Fatalf("decode identity: %v", err)
	}

	cert := signedNotificationCertificate(t, h, owner.ID, name, 5*24*time.Hour)

	if _, err := h.srv.RunLifecycleOnce(t.Context()); err != nil {
		t.Fatalf("run lifecycle scheduler: %v", err)
	}
	if err := h.srv.Drain(t.Context()); err != nil {
		t.Fatalf("drain notification outbox: %v", err)
	}

	alert := sink.LastAlert()
	if alert.CertificateID != cert.ID || !alert.NotAfter.Equal(*cert.NotAfter) {
		t.Fatalf("expiry escalation does not identify the exact signed leaf: %+v", alert)
	}
	if alert.OwnerID != owner.ID || alert.OwnerName != owner.Name || alert.OwnerEmail != owner.Email {
		t.Fatalf("alert owner fields = id:%q name:%q email:%q, want %+v", alert.OwnerID, alert.OwnerName, alert.OwnerEmail, owner)
	}
	if alert.Severity != notify.AlertSeverityCritical {
		t.Fatalf("alert severity = %q, want %q", alert.Severity, notify.AlertSeverityCritical)
	}
	if alert.ThresholdDays == nil || *alert.ThresholdDays != 5 {
		t.Fatalf("alert threshold_days = %v, want 5", alert.ThresholdDays)
	}
	if !hasAlertRecipient(alert.EscalationRecipients, "owner", owner.ID, owner.Email) {
		t.Fatalf("alert escalation recipients missing owner: %+v", alert.EscalationRecipients)
	}
	if !hasAlertRecipient(alert.EscalationRecipients, "approver", "ra-one@example.test", "ra-one@example.test") ||
		!hasAlertRecipient(alert.EscalationRecipients, "approver", "ra-two@example.test", "ra-two@example.test") {
		t.Fatalf("alert escalation recipients missing approvers: %+v", alert.EscalationRecipients)
	}

	status, body = secretsReq(t, h, http.MethodGet, "/api/v1/notifications?limit=10", tok, nil)
	if status != http.StatusOK {
		t.Fatalf("list notifications: status %d body %s", status, body)
	}
	var listed struct {
		Items []struct {
			OwnerEmail           string                  `json:"owner_email"`
			EscalationRecipients []notify.AlertRecipient `json:"escalation_recipients"`
		} `json:"items"`
	}
	if err := json.Unmarshal(body, &listed); err != nil {
		t.Fatalf("decode notifications: %v (%s)", err, body)
	}
	if len(listed.Items) == 0 || listed.Items[0].OwnerEmail != owner.Email {
		t.Fatalf("notification inbox owner email = %+v, want %q", listed.Items, owner.Email)
	}
	if !hasAlertRecipient(listed.Items[0].EscalationRecipients, "approver", "ra-one@example.test", "ra-one@example.test") {
		t.Fatalf("notification inbox missing approver escalation: %+v", listed.Items[0].EscalationRecipients)
	}
}

func TestServedNotificationAPIDeadLetterRequeueAndRead(t *testing.T) {
	checkNotificationRetry(t, false)
}

func TestServedReadCannotHideFailedDelivery(t *testing.T) {
	checkNotificationRetry(t, true)
}

func checkNotificationRetry(t *testing.T, readBeforeFailure bool) {
	t.Helper()
	ch := &flakyNotificationChannel{err: errors.New("smtp unavailable")}
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.NotificationChannels = []notify.Notifier{ch}
	})
	tok := seedScopedToken(t, h.store, h.tenant, "notifications:read", "notifications:write")

	alert := notify.Alert{
		Kind:          notify.KindCertificateExpiry,
		TenantID:      h.tenant,
		CertificateID: "cert-dead-letter-001",
		Subject:       "cn=dead-letter.served.test",
		Severity:      notify.AlertSeverityCritical,
		Detail:        "operator must see this failed dispatch",
	}
	payload, err := json.Marshal(alert)
	if err != nil {
		t.Fatalf("marshal alert: %v", err)
	}
	var outboxID int64
	if err := h.store.WithTenant(context.Background(), h.tenant, func(tx pgx.Tx) error {
		id, err := h.srv.outbox.Enqueue(context.Background(), tx, orchestrator.Entry{
			TenantID:       h.tenant,
			Destination:    notify.DestinationExpiry,
			IdempotencyKey: "notif-c8-3-dead-letter",
			Payload:        payload,
		})
		outboxID = id
		return err
	}); err != nil {
		t.Fatalf("enqueue notification outbox: %v", err)
	}
	if readBeforeFailure {
		// The reader can open a notice before the last delivery attempt.
		// A read timestamp must not remove a subsequent failure or the retry.
		noticed := "/api/v1/notifications/" + strconv.FormatInt(shownOutboxID(h.tenant, outboxID), 10)
		readStatus, readBody := secretsReqKey(t, h, http.MethodPost, noticed+"/read", tok, "read-before-attempt", nil)
		if readStatus != http.StatusOK || !bytes.Contains(readBody, []byte("\"read_at\"")) {
			t.Fatalf("mark pending notice read: HTTP %d", readStatus)
		}
	}
	if _, err := h.store.SystemPool().Exec(context.Background(),
		`UPDATE outbox
		    SET status = 'failed',
		        attempts = 10,
		        last_error = 'smtp unavailable',
		        next_attempt_at = now()
		  WHERE tenant_id = $1 AND id = $2`,
		h.tenant, outboxID); err != nil {
		t.Fatalf("force failed notification row: %v", err)
	}

	status, body := secretsReq(t, h, http.MethodGet, "/api/v1/notifications?status=dead", tok, nil)
	if status != http.StatusOK {
		t.Fatalf("list dead notifications: status %d body %s", status, body)
	}
	var listed struct {
		Items []struct {
			ID            string `json:"id"`
			Status        string `json:"status"`
			Attempts      int    `json:"attempts"`
			LastError     string `json:"last_error"`
			CertificateID string `json:"certificate_id"`
		} `json:"items"`
	}
	if err := json.Unmarshal(body, &listed); err != nil {
		t.Fatalf("decode list: %v", err)
	}
	if len(listed.Items) != 1 {
		t.Fatalf("dead notification count = %d, want 1; body %s", len(listed.Items), body)
	}
	notificationID := listed.Items[0].ID
	if notificationID == "" || listed.Items[0].Status != "dead" || listed.Items[0].LastError == "" || listed.Items[0].CertificateID != alert.CertificateID {
		t.Fatalf("bad dead notification: %+v", listed.Items[0])
	}

	if readBeforeFailure {
		code, detail := secretsReq(t, h, http.MethodGet, "/api/v1/notifications/"+notificationID, tok, nil)
		var failed struct {
			Status string    `json:"status"`
			ReadAt time.Time `json:"read_at"`
		}
		if code != http.StatusOK || json.Unmarshal(detail, &failed) != nil || failed.Status != "dead" || failed.ReadAt.IsZero() {
			t.Fatalf("failure and original read receipt must both be visible: %d %+v", code, failed)
		}
	}
	ch.err = nil
	status, body = secretsReqKey(t, h, http.MethodPost, "/api/v1/notifications/"+notificationID+"/requeue", tok, "notif-c8-3-requeue", nil)
	if status != http.StatusOK {
		t.Fatalf("requeue notification: status %d body %s", status, body)
	}
	status, body = secretsReqKey(t, h, http.MethodPost, "/api/v1/notifications/"+notificationID+"/requeue", tok, "notif-c8-3-requeue", nil)
	if status != http.StatusOK {
		t.Fatalf("replay requeue notification: status %d body %s", status, body)
	}
	if err := h.srv.Drain(t.Context()); err != nil {
		t.Fatalf("drain requeued notification: %v", err)
	}
	if ch.deliveries() != 1 {
		t.Fatalf("requeued notification deliveries = %d, want 1", ch.deliveries())
	}

	status, body = secretsReqKey(t, h, http.MethodPost, "/api/v1/notifications/"+notificationID+"/read", tok, "notif-c8-3-read", nil)
	if status != http.StatusOK {
		t.Fatalf("mark notification read: status %d body %s", status, body)
	}
	status, body = secretsReq(t, h, http.MethodGet, "/api/v1/notifications/"+notificationID, tok, nil)
	if status != http.StatusOK {
		t.Fatalf("get notification: status %d body %s", status, body)
	}
	var got struct {
		ID     string `json:"id"`
		Status string `json:"status"`
		ReadAt string `json:"read_at"`
	}
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("decode get: %v", err)
	}
	if got.ID != notificationID || got.Status != "read" || got.ReadAt == "" {
		t.Fatalf("read notification = %+v, want id %s with read status", got, notificationID)
	}
}

type servedWebhookSink struct {
	srv    *httptest.Server
	secret []byte

	mu       sync.Mutex
	accepted int
	last     notify.Alert
	alerts   []notify.Alert
}

type flakyNotificationChannel struct {
	mu    sync.Mutex
	err   error
	count int
}

type namedFlakyNotificationChannel struct {
	mu    sync.Mutex
	name  string
	err   error
	count int
}

type capturingEmailSender struct {
	mu    sync.Mutex
	count int
}

func (s *capturingEmailSender) Send(context.Context, string, []string, []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.count++
	return nil
}

func (s *capturingEmailSender) deliveries() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.count
}

type multiChannelHTTPSink struct {
	srv *httptest.Server

	mu     sync.Mutex
	counts map[string]int
}

func (f *flakyNotificationChannel) Name() string { return "email" }

func (f *flakyNotificationChannel) Notify(context.Context, notify.Alert) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return f.err
	}
	f.count++
	return nil
}

func (f *flakyNotificationChannel) deliveries() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.count
}

func (f *namedFlakyNotificationChannel) Name() string { return f.name }

func (f *namedFlakyNotificationChannel) Notify(context.Context, notify.Alert) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return f.err
	}
	f.count++
	return nil
}

func (f *namedFlakyNotificationChannel) setError(err error) {
	f.mu.Lock()
	f.err = err
	f.mu.Unlock()
}

func (f *namedFlakyNotificationChannel) deliveries() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.count
}

func newMultiChannelHTTPSink(t *testing.T) *multiChannelHTTPSink {
	t.Helper()
	s := &multiChannelHTTPSink{counts: make(map[string]int)}
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.counts[r.URL.Path]++
		s.mu.Unlock()
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusAccepted)
	}))
	t.Cleanup(s.srv.Close)
	return s
}

func (s *multiChannelHTTPSink) URL(path string) string { return s.srv.URL + path }
func (s *multiChannelHTTPSink) Client() *http.Client   { return s.srv.Client() }

func (s *multiChannelHTTPSink) Count(path string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.counts[path]
}

func seedNearExpiryNotificationCertificate(t *testing.T, h *servedHarness, tok, name string) store.Certificate {
	t.Helper()
	status, body := secretsReq(t, h, http.MethodPost, "/api/v1/owners", tok, map[string]any{
		"kind": "workload",
		"name": name + "-owner",
	})
	if status != http.StatusCreated {
		t.Fatalf("create owner: status %d body %s", status, body)
	}
	var owner struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body, &owner); err != nil {
		t.Fatalf("decode owner: %v", err)
	}

	status, body = secretsReq(t, h, http.MethodPost, "/api/v1/identities", tok, map[string]any{
		"kind":     "x509_certificate",
		"name":     name,
		"owner_id": owner.ID,
	})
	if status != http.StatusCreated {
		t.Fatalf("create identity: status %d body %s", status, body)
	}
	var ident struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body, &ident); err != nil {
		t.Fatalf("decode identity: %v", err)
	}

	cert := signedNotificationCertificate(t, h, owner.ID, name, 72*time.Hour)

	return cert
}

func hasAlertRecipient(recipients []notify.AlertRecipient, kind, subject, email string) bool {
	for _, r := range recipients {
		if r.Kind == kind && r.Subject == subject && r.Email == email {
			return true
		}
	}
	return false
}

func newServedWebhookSink(t *testing.T, secret []byte) *servedWebhookSink {
	t.Helper()
	s := &servedWebhookSink{secret: append([]byte(nil), secret...)}
	s.srv = httptest.NewServer(http.HandlerFunc(s.handle))
	t.Cleanup(s.srv.Close)
	return s
}

func (s *servedWebhookSink) URL() string          { return s.srv.URL }
func (s *servedWebhookSink) Client() *http.Client { return s.srv.Client() }

func (s *servedWebhookSink) Accepted() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.accepted
}

func (s *servedWebhookSink) LastAlert() notify.Alert {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.last
}

func (s *servedWebhookSink) AlertKind(kind string) (notify.Alert, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, alert := range s.alerts {
		if alert.Kind == kind {
			return alert, true
		}
	}
	return notify.Alert{}, false
}

func (s *servedWebhookSink) handle(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	want := "sha256=" + hex.EncodeToString(crypto.HMACSHA256(s.secret, body))
	if got := r.Header.Get("X-Trstctl-Signature"); got != want {
		http.Error(w, `{"error":"invalid signature"}`, http.StatusUnauthorized)
		return
	}
	var alert notify.Alert
	if err := json.Unmarshal(body, &alert); err != nil {
		http.Error(w, `{"error":"malformed alert"}`, http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	s.accepted++
	s.last = alert
	s.alerts = append(s.alerts, alert)
	s.mu.Unlock()
	w.WriteHeader(http.StatusOK)
}

// Expiry fixtures use an actual short-lived UDS-signed leaf and its original
// validity anchor. Editing a previously signed certificate's dates would test
// refusal of contradictory inventory, not notification delivery. The public
// owner/identity setup remains; this helper is not an API TTL-control claim.
func signedNotificationCertificate(t *testing.T, h *servedHarness, ownerID, name string, ttl time.Duration) store.Certificate {
	t.Helper()
	key, err := crypto.GenerateHostSubjectKey(name, []string{name})
	if err != nil {
		t.Fatal(err)
	}
	defer key.Destroy()
	issued, err := h.srv.issueLeafWithValidity(withPlatformIssuanceTenant(t.Context(), h.tenant), key.CSRDER, ttl, crypto.LeafProfile{ClampTTLToIssuer: true})
	if err != nil {
		t.Fatal(err)
	}
	info, err := certinfo.Inspect(issued.DER)
	if err != nil {
		t.Fatal(err)
	}
	var assigned *string
	if ownerID != "" {
		assigned = &ownerID
	}
	cert, err := h.srv.orch.RecordCertificate(t.Context(), h.tenant, store.Certificate{
		OwnerID: assigned, Subject: info.Subject, SANs: info.DNSNames, Issuer: info.Issuer,
		Serial: info.SerialNumber, Fingerprint: info.SHA256Fingerprint, KeyAlgorithm: info.KeyAlgorithm,
		Source: "issued", CertificateDER: issued.DER, NotBefore: &info.NotBefore, NotAfter: &info.NotAfter,
		ValidityAnchor: &issued.ValidityAnchor,
	})
	if err != nil {
		t.Fatalf("record signed near-expiry certificate: %v", err)
	}
	if !cert.NotBefore.Equal(info.NotBefore) || !cert.NotAfter.Equal(info.NotAfter) || !bytes.Equal(cert.CertificateDER, issued.DER) {
		t.Fatal("notification fixture lost exact signed certificate validity")
	}
	return cert
}
