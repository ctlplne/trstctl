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

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// A renewal that nothing can carry out is not a renewal: with its destination
// switched off a site is held with the reason, its owner is warned, and it goes
// on by itself once the destination is back.
func TestServedRenewalIsHeldWhileItsDestinationIsSwitchedOff(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.LifecycleRenewBefore = 30 * 24 * time.Hour
		d.LifecycleAlertBefore = 30 * 24 * time.Hour
	})
	ctx := t.Context()
	tok := seedScopedToken(t, h.store, h.tenant, "identities:read", "identities:write", "lifecycle:read")
	owner, err := h.srv.orch.CreateOwner(ctx, h.tenant, "workload", "held owner", "")
	if err != nil {
		t.Fatal(err)
	}
	target := func(name string) string {
		t.Helper()
		id := uuid.NewString()
		cfg, _ := json.Marshal(map[string]any{"profile": "lab-nginx", "cert_path": "/srv/" + name + ".crt", "key_path": "/srv/" + name + ".key", "verify_address": "10.0.0.48:443"})
		if err := h.store.UpsertDeploymentTarget(ctx, store.DeploymentTarget{ID: id, TenantID: h.tenant, Name: "lab/" + name, Type: "nginx", Config: cfg, Enabled: true, EnabledSet: true}); err != nil {
			t.Fatal(err)
		}
		return id
	}
	// A deployed identity on its target with a short-lived issued leaf: due.
	deployed := func(name, targetID string) (store.Identity, store.Certificate) {
		t.Helper()
		attrs, _ := json.Marshal(map[string]any{"deployment_target_id": targetID, "connector": "nginx", "target": "lab/" + name, "dns_names": []string{name}})
		ident, err := h.srv.orch.CreateIdentity(ctx, h.tenant, store.Identity{Kind: store.KindX509Certificate, Name: name, OwnerID: owner.ID, Attributes: attrs})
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
		defer key.Destroy()
		issued, err := h.srv.issueLeafWithValidity(ctx, key.CSRDER, 72*time.Hour, crypto.LeafProfile{ClampTTLToIssuer: true})
		if err != nil {
			t.Fatal(err)
		}
		info, err := certinfo.Inspect(issued.DER)
		if err != nil {
			t.Fatal(err)
		}
		// Recorded without a validity anchor, like an inventoried leaf: the
		// sweep then uses the fixed lead, and a 72h leaf is inside 30d.
		cert, err := h.srv.orch.RecordCertificate(ctx, h.tenant, store.Certificate{
			OwnerID: &owner.ID, Subject: info.Subject, SANs: info.DNSNames, Issuer: info.Issuer,
			Serial: info.SerialNumber, Fingerprint: info.SHA256Fingerprint, KeyAlgorithm: info.KeyAlgorithm,
			Source: "issued", CertificateDER: issued.DER, NotBefore: &info.NotBefore, NotAfter: &info.NotAfter,
		})
		if err != nil {
			t.Fatal(err)
		}
		return ident, cert
	}
	targetID := target("held")
	ident, cert := deployed("held.example.test", targetID)
	switchTarget := func(on bool) {
		t.Helper()
		row, err := h.store.GetDeploymentTarget(ctx, h.tenant, targetID)
		if err != nil {
			t.Fatal(err)
		}
		row.Enabled, row.EnabledSet = on, true
		if err := h.store.UpsertDeploymentTarget(ctx, row); err != nil {
			t.Fatal(err)
		}
	}
	sweep := func() string {
		t.Helper()
		if _, err := h.srv.RunLifecycleOnce(ctx); err != nil {
			t.Fatalf("lifecycle sweep: %v", err)
		}
		got, err := h.store.GetIdentity(ctx, h.tenant, ident.ID)
		if err != nil {
			t.Fatal(err)
		}
		return got.Status
	}

	switchTarget(false)
	if got := sweep(); got != "deployed" {
		t.Fatalf("status with the destination off = %q; no renewal can start", got)
	}
	status, body := secretsReq(t, h, http.MethodGet, "/api/v1/identities/"+ident.ID, tok, nil)
	if status != http.StatusOK || !strings.Contains(string(body), `"renewal_blocked":"the destination lab/held is switched off`) {
		t.Fatalf("identity view = %d %s; want the reason and what to do", status, body)
	}
	var detail string
	if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT convert_from(payload, 'UTF8')::jsonb->>'detail' FROM outbox
			WHERE tenant_id=$1 AND destination=$2 AND idempotency_key=$3`, h.tenant, notify.DestinationRenewalFailure,
			"renewal-blocked:"+ident.ID+":"+cert.Fingerprint+":"+store.BlockDestinationOff).Scan(&detail)
	}); err != nil || !strings.Contains(detail, "switched off") || !strings.Contains(detail, "Switch the destination on") {
		t.Fatalf("blocked renewal warning = %q err=%v", detail, err)
	}

	switchTarget(true)
	if got := sweep(); got != "renewing" {
		t.Fatalf("status with the destination back = %q, want renewing", got)
	}
	// Switched off while the renewal is under way: it does not stay "renewing".
	switchTarget(false)
	if got := sweep(); got != "renewal_failed" {
		t.Fatalf("status of a renewal whose destination went off = %q, want renewal_failed", got)
	}

	// The other things a renewal cannot do without.
	blocked := func(attrs map[string]any) string {
		t.Helper()
		raw, err := json.Marshal(attrs)
		if err != nil {
			t.Fatal(err)
		}
		block, err := h.srv.renewalBlock(ctx, h.tenant, store.Identity{Kind: store.KindX509Certificate, Attributes: raw})
		if err != nil {
			t.Fatal(err)
		}
		return block.Code
	}
	agentTarget := uuid.NewString()
	cfg, err := json.Marshal(map[string]any{"executor": "agent", "required_agent_id": uuid.NewString()})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.store.UpsertDeploymentTarget(ctx, store.DeploymentTarget{ID: agentTarget, TenantID: h.tenant, Name: "lab/gone-agent", Type: "nginx", Config: cfg, Enabled: true, EnabledSet: true}); err != nil {
		t.Fatal(err)
	}
	for want, attrs := range map[string]map[string]any{
		store.BlockDestinationRemoved: {"deployment_target_id": uuid.NewString()},
		store.BlockAgentRemoved:       {"deployment_target_id": agentTarget},
		store.BlockAuthorityRetired:   {"issuing_authority_source": "private", "issuing_authority_id": uuid.NewString()},
		store.BlockRuleRetired:        {"profile_name": "no-such-rule"},
	} {
		if got := blocked(attrs); got != want {
			t.Errorf("block for %v = %q, want %q", attrs, got, want)
		}
	}
}

// Leaving without revoking: a handed-over site keeps its certificate, is neither
// renewed nor warned about, and stays listed with what its new keeper needs.
func TestServedHandedOverSiteKeepsItsCertificateAndIsLeftAlone(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.LifecycleRenewBefore = 30 * 24 * time.Hour
		d.LifecycleAlertBefore = 30 * 24 * time.Hour
	})
	ctx := t.Context()
	tok := seedScopedToken(t, h.store, h.tenant, "identities:read", "identities:write", "certs:revoke", "owners:read", "lifecycle:read", "connectors:read")
	owner, err := h.srv.orch.CreateOwner(ctx, h.tenant, "workload", "held owner", "")
	if err != nil {
		t.Fatal(err)
	}
	target := func(name string) string {
		t.Helper()
		id := uuid.NewString()
		cfg, _ := json.Marshal(map[string]any{"profile": "lab-nginx", "cert_path": "/srv/" + name + ".crt", "key_path": "/srv/" + name + ".key", "verify_address": "10.0.0.48:443"})
		if err := h.store.UpsertDeploymentTarget(ctx, store.DeploymentTarget{ID: id, TenantID: h.tenant, Name: "lab/" + name, Type: "nginx", Config: cfg, Enabled: true, EnabledSet: true}); err != nil {
			t.Fatal(err)
		}
		return id
	}
	// A deployed identity on its target with a short-lived issued leaf: due.
	deployed := func(name, targetID string) (store.Identity, store.Certificate) {
		t.Helper()
		attrs, _ := json.Marshal(map[string]any{"deployment_target_id": targetID, "connector": "nginx", "target": "lab/" + name, "dns_names": []string{name}})
		ident, err := h.srv.orch.CreateIdentity(ctx, h.tenant, store.Identity{Kind: store.KindX509Certificate, Name: name, OwnerID: owner.ID, Attributes: attrs})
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
		defer key.Destroy()
		issued, err := h.srv.issueLeafWithValidity(ctx, key.CSRDER, 72*time.Hour, crypto.LeafProfile{ClampTTLToIssuer: true})
		if err != nil {
			t.Fatal(err)
		}
		info, err := certinfo.Inspect(issued.DER)
		if err != nil {
			t.Fatal(err)
		}
		// Recorded without a validity anchor, like an inventoried leaf: the
		// sweep then uses the fixed lead, and a 72h leaf is inside 30d.
		cert, err := h.srv.orch.RecordCertificate(ctx, h.tenant, store.Certificate{
			OwnerID: &owner.ID, Subject: info.Subject, SANs: info.DNSNames, Issuer: info.Issuer,
			Serial: info.SerialNumber, Fingerprint: info.SHA256Fingerprint, KeyAlgorithm: info.KeyAlgorithm,
			Source: "issued", CertificateDER: issued.DER, NotBefore: &info.NotBefore, NotAfter: &info.NotAfter,
		})
		if err != nil {
			t.Fatal(err)
		}
		return ident, cert
	}
	targetID := target("taken")
	ident, cert := deployed("taken.example.test", targetID)
	// The delivery that ties the certificate to the site, as a real deploy records it.
	if _, err := h.srv.orch.RecordConnectorDelivery(ctx, h.tenant, store.ConnectorDeliveryReceipt{
		ID: uuid.NewString(), IdentityID: &ident.ID, Destination: "connector.deploy", Connector: "nginx", Target: "lab/taken",
		Fingerprint: cert.Fingerprint, Status: "verified", IdempotencyKey: "taken-deploy",
	}); err != nil {
		t.Fatal(err)
	}
	handOver := func(key string, preview bool) string {
		t.Helper()
		status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/identities/hand-over", tok, key,
			map[string]any{"identity_ids": []string{ident.ID}, "handed_to": "Edge platform team", "preview": preview})
		if status != http.StatusOK {
			t.Fatalf("hand-over = %d %s", status, body)
		}
		return string(body)
	}
	if body := handOver("hand-preview", true); !strings.Contains(body, `"result":"would_hand_over"`) || !strings.Contains(body, `"state":"deployed"`) {
		t.Fatalf("preview changed or misreported the site: %s", body)
	}
	if body := handOver("hand-over", false); !strings.Contains(body, `"result":"handed_over"`) {
		t.Fatalf("hand-over = %s", body)
	}
	if _, err := h.srv.RunLifecycleOnce(ctx); err != nil {
		t.Fatalf("lifecycle sweep: %v", err)
	}
	got, err := h.store.GetIdentity(ctx, h.tenant, ident.ID)
	if err != nil || got.Status != "handed_over" {
		t.Fatalf("identity = %q err=%v; a handed-over site is not renewed", got.Status, err)
	}
	kept, err := h.store.GetCertificate(ctx, h.tenant, cert.ID)
	if err != nil || kept.Status != "active" {
		t.Fatalf("certificate = %q err=%v; a hand-over revokes nothing", kept.Status, err)
	}
	quiet, err := h.store.ClosedSiteFingerprints(ctx, h.tenant, []string{cert.Fingerprint})
	if err != nil || !quiet[cert.Fingerprint] {
		t.Fatalf("warnings about the handed-over certificate are not held back: %v err=%v", quiet, err)
	}
	status, body := secretsReq(t, h, http.MethodGet, "/api/v1/identities/handed-over", tok, nil)
	for _, want := range []string{`"handed_to":"Edge platform team"`, `"handed_over_at":`, `"serial":"` + cert.Serial + `"`,
		`"not_after":`, `"owner":{"name":"held owner"`, `"cert_path":"/srv/taken.crt"`, `"key_path":"/srv/taken.key"`} {
		if status != http.StatusOK || !strings.Contains(string(body), want) {
			t.Fatalf("handed-over list = %d %s; want %s", status, body, want)
		}
	}
	// The generic lifecycle request cannot take a site out this way or back.
	if status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/identities/"+ident.ID+"/transitions", tok, "hand-back",
		map[string]any{"to": "deployed", "reason": "take it back"}); status == http.StatusOK {
		t.Fatalf("a handed-over site moved again: %s", body)
	}
	if err := projections.New(h.store).Rebuild(ctx, h.log); err != nil {
		t.Fatalf("rebuild: %v", err)
	}
	if got, err := h.store.GetIdentity(ctx, h.tenant, ident.ID); err != nil || got.Status != "handed_over" {
		t.Fatalf("status after a rebuild = %q err=%v", got.Status, err)
	}
}
