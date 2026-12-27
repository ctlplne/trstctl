// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"encoding/pem"
	"net/http"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/assistant"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/orchestrator"
)

// A first installation that the host refuses reads the same for the assistant as on Home and
// on the certificate: the view answers, the reason comes with it, and today's list counts it.
func TestServedAssistantSaysWhyAnInstallationFailed(t *testing.T) {
	h, _, identityID := servedHostRevocationFixtureWith(t, func(d *Deps) {
		withMCPWriteToolsEnabled()(d)
		d.AIRateMax = 100
	})
	ctx := t.Context()
	job := claimOneRenewal(t, ctx, h)
	key, err := crypto.GenerateHostSubjectKey("mail.revocation.test", []string{"mail.revocation.test"})
	if err != nil {
		t.Fatal(err)
	}
	defer key.Destroy()
	if _, err := h.client.SignJobCSR(ctx, &transport.SignJobCSRRequest{JobID: job.JobID, Attempt: job.Attempt, CSRDER: key.CSRDER}); err != nil {
		t.Fatal(err)
	}
	detail := transport.JoinHostDetail(transport.RenewInstallRefusedWrite, []string{"the path is outside the allowed roots"})
	if result, err := h.client.ReportJobResult(ctx, h.report(t, job.JobID, job.Attempt, transport.JobOutcomeFailed, detail, "")); err != nil || !result.Accepted {
		t.Fatalf("failure report: result=%v err=%v", result, err)
	}
	admin := seedScopedTokenSubject(t, h.store, h.tenant, "answers-admin", "*")
	reader, _ := makeAssistantKey(t, h.servedHarness, admin, "reader", assistant.ReadScopes()...)
	at := map[string]any{"path_params": map[string]any{"id": identityID}}

	view, raw := callMCPTool(t, h.servedHarness, reader, "rest_get_identity_application_view", at)
	if attributeOfAny(view, "identity_application", "inventory_state") != "delivery_failed" ||
		!strings.Contains(attributeOfAny(view, "", "installation_failure"), "allowed roots") {
		t.Errorf("application view: %s", raw)
	}
	identity, raw := callMCPTool(t, h.servedHarness, reader, "rest_get_identity", at)
	if !strings.Contains(attributeOfAny(identity, "", "installation_failure"), "allowed roots") {
		t.Errorf("why it failed: %s", raw)
	}
	health, raw := callMCPTool(t, h.servedHarness, reader, "rest_get_certificate_health", nil)
	if attributeOfAny(health, "home", "installations_refused") != "1" || attributeOfAny(health, "installation_refused", "identity_id") != identityID {
		t.Errorf("what to do first: %s", raw)
	}
	if strings.Contains(string(raw), "with the same permissions") {
		t.Errorf("the assistant is sent to an address its key may not call: %s", raw)
	}
}

// A change that cannot run reaches nobody. One that can says in the list what it is, and to
// the person who opens it what it would do.
func TestServedAssistantChangesThatCannotRunReachNobody(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, withMCPWriteToolsEnabled(), func(d *Deps) { d.AIRateMax = 100 })
	admin := seedScopedTokenSubject(t, h.store, h.tenant, "changes-admin", "*")
	writer := seedScopedTokenSubject(t, h.store, h.tenant, "changes-writer", "identities:read", "identities:write", "certs:revoke")
	identity := mcpGateIdentity(t, h, "impossible", orchestrator.StateDeployed)
	revoke := func(key string) (int, mcpWriteResult, string) {
		t.Helper()
		status, raw := doBearer(t, h.ts, http.MethodPost, "/api/v1/mcp/tools/rest_transition_identity", writer, key, map[string]any{
			"path_params": map[string]string{"id": identity.ID}, "body": map[string]string{"to": "revoked", "reason": "superseded"},
		})
		var got mcpWriteResult
		_ = json.Unmarshal(raw, &got)
		return status, got, string(raw)
	}
	waiting := func() []mcpAskedRow {
		t.Helper()
		status, raw := doBearer(t, h.ts, http.MethodGet, "/api/v1/approval-requests?status=pending", admin, "", nil)
		var list struct{ Items []mcpAskedRow }
		if status != http.StatusOK || json.Unmarshal(raw, &list) != nil {
			t.Fatalf("queue = %d %s", status, raw)
		}
		return list.Items
	}
	status, proposed, body := revoke("revoke-once")
	if status != http.StatusAccepted || proposed.ApprovalRequestID == "" {
		t.Fatalf("proposal = %d %s", status, body)
	}
	rows := waiting()
	if len(rows) != 1 {
		t.Fatalf("%d requests wait", len(rows))
	}
	if _, raw := doBearer(t, h.ts, http.MethodGet, "/api/v1/approval-requests?status=pending", admin, "", nil); !strings.Contains(string(raw), "Revoke for "+identity.Name) {
		t.Errorf("the list does not say what is asked: %s", raw)
	}
	if !rows[0].asks("what it does 1", identity.Name) || !rows[0].asks("to", "revoked") {
		t.Errorf("the person reads %+v", rows[0].Asked)
	}
	if err := h.srv.orch.Transition(t.Context(), h.tenant, identity.ID, orchestrator.StateRevoked, "superseded"); err != nil {
		t.Fatal(err)
	}
	status, _, body = revoke("revoke-again")
	if status != http.StatusConflict || !strings.Contains(body, "already revoked") {
		t.Errorf("revoking what is revoked = %d %s", status, body)
	}
	if rows := waiting(); len(rows) != 1 || !rows[0].asks("what it does 1", "can no longer be made") {
		t.Errorf("requests after the impossible one: %+v", rows)
	}
}

// An expired certificate is the same thing by every way in: its status says expired, and the
// lifecycle status stays what the record says.
func TestServedAssistantSaysWhatTheAPISaysOfAnExpiredCertificate(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, withMCPWriteToolsEnabled(), func(d *Deps) { d.AIRateMax = 100 })
	admin := seedScopedTokenSubject(t, h.store, h.tenant, "expired-admin", "*")
	signer, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(signer.Destroy)
	der, err := crypto.SelfSignedCACert(signer, "Ends Soon", 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	status, raw := doBearer(t, h.ts, http.MethodPost, "/api/v1/certificates", admin, "import-expiring",
		map[string]any{"pem": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))})
	var made struct{ ID string }
	if status >= 300 || json.Unmarshal(raw, &made) != nil {
		t.Fatalf("import: %d %s", status, raw)
	}
	time.Sleep(3 * time.Second)
	var served struct {
		Status    string `json:"status"`
		Lifecycle string `json:"lifecycle_status"`
	}
	status, raw = doBearer(t, h.ts, http.MethodGet, "/api/v1/certificates/"+made.ID, admin, "", nil)
	if status != http.StatusOK || json.Unmarshal(raw, &served) != nil || served.Status != "expired" {
		t.Fatalf("the API reads %d %s", status, raw)
	}
	reader, _ := makeAssistantKey(t, h, admin, "expired", assistant.ReadScopes()...)
	for _, tool := range []string{"rest_list_certificates", "rest_get_certificate"} {
		args := map[string]any{}
		if tool == "rest_get_certificate" {
			args["path_params"] = map[string]any{"id": made.ID}
		}
		result, raw := callMCPTool(t, h, reader, tool, args)
		if attributeOfAny(result, "", "status") != served.Status || attributeOfAny(result, "", "lifecycle_status") != served.Lifecycle {
			t.Errorf("%s disagrees with the API (%s, %s): %s", tool, served.Status, served.Lifecycle, raw)
		}
	}
}
