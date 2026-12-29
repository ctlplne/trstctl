// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/store"
)

// siteInUse records a deployed site with a certificate that ends in three days.
func siteInUse(t *testing.T, h *servedHarness, ownerID, name string) (identityID, fingerprint string) {
	t.Helper()
	ctx := t.Context()
	targetID := uuid.NewString()
	cfg, _ := json.Marshal(map[string]any{"profile": "lab-nginx", "cert_path": "/srv/" + name + ".crt", "key_path": "/srv/" + name + ".key",
		"verify_address": "10.0.0.48:443"})
	if err := h.store.UpsertDeploymentTarget(ctx, store.DeploymentTarget{ID: targetID, TenantID: h.tenant, Name: "lab/" + name, Type: "nginx",
		Config: cfg, Enabled: true, EnabledSet: true}); err != nil {
		t.Fatal(err)
	}
	attrs, _ := json.Marshal(map[string]any{"deployment_target_id": targetID, "connector": "nginx", "target": "lab/" + name, "dns_names": []string{name}})
	ident, err := h.srv.orch.CreateIdentity(ctx, h.tenant, store.Identity{Kind: store.KindX509Certificate, Name: name, OwnerID: ownerID, Attributes: attrs})
	if err != nil {
		t.Fatal(err)
	}
	ident.Status = "deployed"
	if err := h.store.UpsertIdentity(ctx, ident); err != nil {
		t.Fatal(err)
	}
	key, err := crypto.GenerateHostSubjectKey(name, []string{name})
	if err != nil {
		t.Fatal(err)
	}
	issued, err := h.srv.issueLeafWithValidity(ctx, key.CSRDER, 72*time.Hour, crypto.LeafProfile{ClampTTLToIssuer: true})
	key.Destroy()
	if err != nil {
		t.Fatal(err)
	}
	info, err := certinfo.Inspect(issued.DER)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.srv.orch.RecordCertificate(ctx, h.tenant, store.Certificate{OwnerID: &ownerID, Subject: info.Subject, SANs: info.DNSNames,
		Issuer: info.Issuer, Serial: info.SerialNumber, Fingerprint: info.SHA256Fingerprint, KeyAlgorithm: info.KeyAlgorithm, Source: "issued",
		CertificateDER: issued.DER, NotBefore: &info.NotBefore, NotAfter: &info.NotAfter}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.srv.orch.RecordConnectorDelivery(ctx, h.tenant, store.ConnectorDeliveryReceipt{ID: uuid.NewString(), IdentityID: &ident.ID,
		Destination: "connector.deploy", Connector: "nginx", Target: "lab/" + name, Fingerprint: info.SHA256Fingerprint, Status: "verified",
		IdempotencyKey: "deploy-" + name}); err != nil {
		t.Fatal(err)
	}
	return ident.ID, info.SHA256Fingerprint
}

// Handing sites over ends their renewal and every warning about them, so it asks what closing
// them asks: the right to revoke and, where the deployment wants two people, a second person.
// The owner is told, and there is a way back while the certificate is valid.
func TestServedHandOverAsksWhatClosingAsksAndHasAWayBack(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.RequireApproval, d.RequiredApprovals = true, 1
		d.LifecycleRenewBefore = 30 * 24 * time.Hour
		d.LifecycleAlertBefore = 30 * 24 * time.Hour
	})
	ctx := context.WithoutCancel(t.Context())
	writer := seedScopedTokenSubject(t, h.store, h.tenant, "mallory@example.test", "identities:read", "identities:write")
	revoker := seedScopedTokenSubject(t, h.store, h.tenant, "rita@example.test", "identities:read", "identities:write", "certs:revoke")
	second := seedScopedTokenSubject(t, h.store, h.tenant, "sam@example.test", "approvals:review", "certs:issue", "identities:read", "identities:write")
	owner, err := h.srv.orch.CreateOwner(ctx, h.tenant, "team", "payments team", "payments-lead@example.test")
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, name := range []string{"pay.example.test", "shop.example.test"} {
		id, _ := siteInUse(t, h, owner.ID, name)
		ids = append(ids, id)
	}
	handOver := map[string]any{"identity_ids": ids, "handed_to": "Edge platform team"}

	status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/identities/hand-over", writer, "writer-hands-over", handOver)
	if status != http.StatusForbidden || !strings.Contains(string(body), "certs:revoke") {
		t.Fatalf("hand-over without certs:revoke = %d %s", status, body)
	}

	status, body = secretsReqKey(t, h, http.MethodPost, "/api/v1/identities/hand-over", revoker, "rita-hands-over", handOver)
	var waiting struct {
		Code    string `json:"code"`
		Request string `json:"approval_request_id"`
	}
	if err := json.Unmarshal(body, &waiting); err != nil || status != http.StatusForbidden || waiting.Request == "" {
		t.Fatalf("hand-over where two people decide = %d %s", status, body)
	}
	if status, body := secretsReq(t, h, http.MethodGet, "/api/v1/identities/handed-over", revoker, nil); status != http.StatusOK || !strings.Contains(string(body), `"items":[]`) {
		t.Fatalf("something was handed over before the approval: %d %s", status, body)
	}
	status, body = secretsReq(t, h, http.MethodGet, "/api/v1/approval-requests?status=pending", second, nil)
	var queue struct {
		Items []servedApprovalRef `json:"items"`
	}
	if err := json.Unmarshal(body, &queue); err != nil || status != http.StatusOK || len(queue.Items) != 1 || queue.Items[0].Action != "hand_over_identities" {
		t.Fatalf("approval queue = %d %s", status, body)
	}
	if status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/approval-requests/"+waiting.Request+"/approvals", second, "sam-approves",
		map[string]any{"intent_digest": queue.Items[0].IntentDigest, "reason": "the sites move"}); status != http.StatusOK {
		t.Fatalf("second person approves = %d %s", status, body)
	}
	status, body = secretsReqKey(t, h, http.MethodPost, "/api/v1/identities/hand-over", revoker, "rita-hands-over", handOver)
	if status != http.StatusOK || strings.Count(string(body), `"result":"handed_over"`) != 2 {
		t.Fatalf("approved hand-over = %d %s", status, body)
	}

	// Neither token may read owners, so the list names none.
	if status, body := secretsReq(t, h, http.MethodGet, "/api/v1/identities/handed-over", revoker, nil); status != http.StatusOK ||
		strings.Contains(string(body), "payments") || !strings.Contains(string(body), "pay.example.test") {
		t.Fatalf("handed-over list without owners:read = %d %s", status, body)
	}
	var notices []string
	rows, err := h.store.SystemPool().Query(ctx, `SELECT convert_from(payload, 'UTF8') FROM outbox
		WHERE tenant_id = $1 AND convert_from(payload, 'UTF8')::jsonb->>'kind' = $2`, h.tenant, notify.KindSitesHandedOver)
	if err != nil {
		t.Fatal(err)
	}
	if notices, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
		t.Fatal(err)
	}
	if len(notices) != 1 {
		t.Fatalf("%d notices to the owner, want 1: %v", len(notices), notices)
	}
	for _, want := range []string{"pay.example.test", "shop.example.test", "Edge platform team", "rita@example.test"} {
		if !strings.Contains(notices[0], want) {
			t.Fatalf("the notice does not name %q: %s", want, notices[0])
		}
	}

	// The way back. It restarts issuance, so it needs certs:issue.
	takeBack := map[string]any{"identity_ids": ids}
	if status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/identities/take-back", revoker, "rita-takes-back", takeBack); status != http.StatusForbidden {
		t.Fatalf("take-back without certs:issue = %d %s", status, body)
	}
	status, body = secretsReqKey(t, h, http.MethodPost, "/api/v1/identities/take-back", second, "sam-takes-back", takeBack)
	if status != http.StatusOK || strings.Count(string(body), `"result":"taken_back"`) != 2 || !strings.Contains(string(body), `"state":"deployed"`) {
		t.Fatalf("take-back = %d %s", status, body)
	}
	if status, body := secretsReq(t, h, http.MethodGet, "/api/v1/identities/handed-over", revoker, nil); status != http.StatusOK || !strings.Contains(string(body), `"items":[]`) {
		t.Fatalf("a site that was taken back is still listed as handed over: %d %s", status, body)
	}
	renewed, err := h.srv.RunLifecycleOnce(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if renewed != 2 {
		t.Fatalf("after the take-back the sweep queued %d renewals, want 2", renewed)
	}
}
