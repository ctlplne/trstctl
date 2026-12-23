// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
)

func TestServedOwnerReviewBindsOperatorBeforeSaveAndReplay(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	const base = "/api/v1/owners"
	admin := seedScopedTokenSubject(t, h.store, h.tenant, "reviewer@lab.example", "owners:write", "owners:read")
	review := map[string]string{"X-Trstctl-Expected-Subject": "reviewer%40lab.example"}
	verify := func(method, path, key string, body map[string]any, status int) []byte {
		t.Helper()
		review["Idempotency-Key"] = key
		check := func(subject string, want int) []byte {
			t.Helper()
			review["X-Trstctl-Expected-Subject"] = subject
			code, b := servedMutationRequestWithHeaders(t, h, method, path, admin, review, body)
			if code != want {
				t.Fatalf("%s: got HTTP %d, want %d", key, code, want)
			}
			return b
		}
		check("someone-else", http.StatusConflict)
		check("bad%ZZ", http.StatusBadRequest)
		const reviewer = "reviewer%40lab.example"
		receipt := check(reviewer, status)
		check("someone-else", http.StatusConflict)
		if string(check(reviewer, status)) != string(receipt) {
			t.Fatalf("%s replay changed the receipt", key)
		}
		return receipt
	}
	payload := map[string]any{"name": "Device operator", "kind": "user", "application_id": "devices", "environment": "test"}
	var person struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(verify(http.MethodPost, base, "contact-add", payload, http.StatusCreated), &person); err != nil || person.ID == "" {
		t.Fatalf("missing contact: %v", err)
	}
	path := base + "/" + person.ID
	payload["environment"] = "production"
	verify(http.MethodPut, path, "contact-update", payload, http.StatusOK)
	verify(http.MethodPost, path+"/attest", "contact-attest", map[string]any{}, http.StatusOK)
	stored, err := h.store.GetOwner(t.Context(), h.tenant, person.ID)
	if err != nil || stored.Environment != "production" || !stored.OwnershipAttested() || stored.OwnershipVerifiedBy != "reviewer@lab.example" {
		t.Fatalf("unexpected confirmation: %v", err)
	}
}

func TestServedBulkOwnerAssignmentChangesOnlyTheSelectedCertificateRows(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	const base = "/api/v1/switching/imports"
	admin := seedScopedTokenSubject(t, h.store, h.tenant, "estate-importer", "certs:write", "certs:read", "owners:write")
	owner := servedCreateID(t, h, admin, "payments-owner", "/api/v1/owners", map[string]any{"kind": "team", "name": "Payments"})
	first, second := strings.Repeat("a1", 32), strings.Repeat("b2", 32)
	input := map[string]any{"name": "Payments listener inventory", "export": "fingerprint_sha256,common_name\n" + first + ",first.example.test\n" + second + ",second.example.test\n"}
	code, body := doBearer(t, h.ts, http.MethodPost, base+"/preview", admin, "", input)
	var preview struct{ Digest string }
	if code != http.StatusOK || json.Unmarshal(body, &preview) != nil || preview.Digest == "" {
		t.Fatalf("estate preview HTTP %d", code)
	}
	input["preview_digest"] = preview.Digest
	if code, _ = doBearer(t, h.ts, http.MethodPost, base, admin, "owner-import", input); code != http.StatusCreated {
		t.Fatalf("estate import HTTP %d", code)
	}
	applySwitchingImportsPass(t, h, t.Context())
	var selected []string
	for _, fingerprint := range []string{first, second} {
		cert, err := h.store.GetCertificateByFingerprint(t.Context(), h.tenant, fingerprint)
		if err != nil || cert.OwnerID != nil {
			t.Fatalf("expected an observed certificate with no owner: %v", err)
		}
		selected = append(selected, "certificate/"+cert.ID)
	}
	const path = "/api/v1/ownership/assignments"
	cmd := map[string]any{"owner_id": owner, "reason": "Payments operates the two TLS listeners.",
		"inventory_ids": []string{selected[0], "certificate/00000000-0000-4000-8000-000000000001"}}
	if code, _ = doBearer(t, h.ts, http.MethodPost, path, admin, "all-must-exist", cmd); code != http.StatusUnprocessableEntity {
		t.Fatalf("partly stale selection HTTP %d", code)
	}
	original, err := h.store.GetCertificateByFingerprint(t.Context(), h.tenant, first)
	if err != nil || original.OwnerID != nil {
		t.Fatalf("incomplete selection assigned its first certificate: %v", err)
	}
	cmd["inventory_ids"] = selected
	review := map[string]string{"Idempotency-Key": "pair-owner", "X-Trstctl-Expected-Subject": "previous-operator"}
	if code, _ := servedMutationRequestWithHeaders(t, h, http.MethodPost, path, admin, review, cmd); code != http.StatusConflict {
		t.Fatalf("changed reviewing account before assignment HTTP %d", code)
	}
	review["X-Trstctl-Expected-Subject"] = "estate-importer"
	code, receipt := servedMutationRequestWithHeaders(t, h, http.MethodPost, path, admin, review, cmd)
	if code != http.StatusOK {
		t.Fatalf("bulk assignment HTTP %d", code)
	}
	if code, body = doBearer(t, h.ts, http.MethodPost, path, admin, "pair-owner", cmd); code != http.StatusOK || string(body) != string(receipt) {
		t.Fatalf("assignment retry lost the original receipt, HTTP %d", code)
	}
	review["X-Trstctl-Expected-Subject"] = "previous-operator"
	if code, _ := servedMutationRequestWithHeaders(t, h, http.MethodPost, path, admin, review, cmd); code != http.StatusConflict {
		t.Fatalf("changed reviewing account replayed another receipt, HTTP %d", code)
	}
	if err := h.srv.proj.Rebuild(t.Context(), h.log); err != nil {
		t.Fatal(err)
	}
	for _, fingerprint := range []string{first, second} {
		cert, err := h.store.GetCertificateByFingerprint(t.Context(), h.tenant, fingerprint)
		if err != nil || cert.OwnerID == nil || *cert.OwnerID != owner || cert.IssuanceEventID != "" {
			t.Fatalf("replayed ownership or observed certificate provenance changed: %v", err)
		}
	}
}

// A certificate is named by the ID that the certificate list shows, or as
// certificate/<id>.
func TestServedOwnerAssignmentAcceptsTheBareCertificateID(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	const base = "/api/v1/switching/imports"
	admin := seedScopedTokenSubject(t, h.store, h.tenant, "estate-importer", "certs:write", "certs:read", "owners:write")
	owner := servedCreateID(t, h, admin, "bare-owner", "/api/v1/owners", map[string]any{"kind": "team", "name": "Payments"})
	fingerprint := strings.Repeat("c3", 32)
	input := map[string]any{"name": "Bare ID inventory", "export": "fingerprint_sha256,common_name\n" + fingerprint + ",bare.example.test\n"}
	code, body := doBearer(t, h.ts, http.MethodPost, base+"/preview", admin, "", input)
	var preview struct{ Digest string }
	if code != http.StatusOK || json.Unmarshal(body, &preview) != nil || preview.Digest == "" {
		t.Fatalf("estate preview HTTP %d", code)
	}
	input["preview_digest"] = preview.Digest
	if code, _ = doBearer(t, h.ts, http.MethodPost, base, admin, "bare-import", input); code != http.StatusCreated {
		t.Fatalf("estate import HTTP %d", code)
	}
	applySwitchingImportsPass(t, h, t.Context())
	cert, err := h.store.GetCertificateByFingerprint(t.Context(), h.tenant, fingerprint)
	if err != nil || cert.OwnerID != nil {
		t.Fatalf("expected an observed certificate with no owner: %v", err)
	}
	cmd := map[string]any{"owner_id": owner, "reason": "Payments operates the listener.", "inventory_ids": []string{cert.ID}}
	if code, body = doBearer(t, h.ts, http.MethodPost, "/api/v1/ownership/assignments", admin, "bare-id", cmd); code != http.StatusOK {
		t.Fatalf("assignment by the bare certificate ID HTTP %d %s", code, body)
	}
	assigned, err := h.store.GetCertificateByFingerprint(t.Context(), h.tenant, fingerprint)
	if err != nil || assigned.OwnerID == nil || *assigned.OwnerID != owner {
		t.Fatalf("the certificate was not assigned: %v", err)
	}
}

// TestServedOwnershipAssignmentIsTenantSafeReplayableAndAuthoritative proves
// that the ownership cockpit changes real lifecycle authority. The same bulk
// decision updates native identity rows, attribution, immutable history, and a
// cold rebuild; a stable retry key cannot append a second decision and a
// neighboring tenant cannot borrow either the owner or inventory identifiers.
func TestServedOwnershipAssignmentIsTenantSafeReplayableAndAuthoritative(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	ctx := context.Background()
	const subject = "ownership-operator@example.test"
	token := seedScopedTokenSubject(t, h.store, h.tenant, subject,
		"owners:read", "owners:write", "identities:read", "identities:write", "nhi:read")

	oldOwnerID := servedCreateID(t, h, token, "ownership-old-owner", "/api/v1/owners", map[string]any{
		"kind": "team", "name": "Legacy platform", "application_id": "APP-OLD", "environment": "production",
	})
	newOwnerID := servedCreateID(t, h, token, "ownership-new-owner", "/api/v1/owners", map[string]any{
		"kind": "service", "name": "Platform Trust", "email": "platform-trust@example.test",
		"application_id": "APP-TRUST", "service": "credential-platform", "business_unit": "Engineering",
		"environment": "production", "escalation_chain": []string{"security-oncall@example.test"},
	})
	identityA := servedCreateID(t, h, token, "ownership-identity-a", "/api/v1/identities", map[string]any{
		"kind": "api_key", "name": "deployment key", "owner_id": oldOwnerID,
	})
	identityB := servedCreateID(t, h, token, "ownership-identity-b", "/api/v1/identities", map[string]any{
		"kind": "workload_identity", "name": "build client", "owner_id": oldOwnerID,
	})
	inventoryIDs := []string{"identity/" + identityB, "identity/" + identityA}
	request := map[string]any{
		"owner_id": newOwnerID, "inventory_ids": inventoryIDs,
		"reason": "Platform Trust owns production credential incident response",
	}
	status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/ownership/assignments", token,
		"ownership-bulk-handoff-1", request)
	if status != http.StatusOK {
		t.Fatalf("assign ownership = %d: %s", status, body)
	}
	firstResponse := append([]byte(nil), body...)
	var result struct {
		OwnerID    string   `json:"owner_id"`
		Assigned   []string `json:"assigned"`
		AssignedBy string   `json:"assigned_by"`
	}
	if err := json.Unmarshal(body, &result); err != nil {
		t.Fatalf("decode ownership assignment: %v (%s)", err, body)
	}
	if result.OwnerID != newOwnerID || result.AssignedBy != subject || len(result.Assigned) != 2 ||
		result.Assigned[0] >= result.Assigned[1] {
		t.Fatalf("ownership assignment lost owner, attribution, bulk membership, or canonical order: %+v", result)
	}

	status, body = secretsReqKey(t, h, http.MethodPost, "/api/v1/ownership/assignments", token,
		"ownership-bulk-handoff-1", request)
	if status != http.StatusOK || string(body) != string(firstResponse) ||
		servedOwnershipAssignmentEventCount(t, h) != 1 {
		t.Fatalf("stable retry changed response or event count: status=%d body=%s events=%d",
			status, body, servedOwnershipAssignmentEventCount(t, h))
	}

	for _, identityID := range []string{identityA, identityB} {
		identity, err := h.store.GetIdentity(ctx, h.tenant, identityID)
		if err != nil || identity.OwnerID != newOwnerID {
			t.Fatalf("native identity owner for %s = %q err=%v, want %s", identityID, identity.OwnerID, err, newOwnerID)
		}
	}
	status, body = secretsReqKey(t, h, http.MethodGet, "/api/v1/ownership/attribution", token, "", nil)
	if status != http.StatusOK || strings.Count(string(body), `"attribution_source":"asset_override"`) != 2 ||
		strings.Count(string(body), `"id":"`+newOwnerID+`"`) != 2 ||
		strings.Count(string(body), `ownership.assignment:`) != 2 {
		t.Fatalf("served attribution does not expose both immutable overrides: status=%d body=%s", status, body)
	}

	assignments, err := h.store.ListOwnershipAssignments(ctx, h.tenant)
	if err != nil || len(assignments) != 2 || assignments[0].SourceEventID == "" {
		t.Fatalf("current assignment projection = %+v err=%v", assignments, err)
	}
	var immutable projections.OwnershipAssigned
	if err := h.log.Replay(ctx, 0, func(event events.Event) error {
		if event.TenantID == h.tenant && event.Type == projections.EventOwnershipAssigned {
			return json.Unmarshal(event.Data, &immutable)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if immutable.Reason != request["reason"] || immutable.AssignedBy != subject || len(immutable.InventoryIDs) != 2 {
		t.Fatalf("immutable decision evidence = %+v", immutable)
	}
	status, body = secretsReqKey(t, h, http.MethodPost, "/api/v1/ownership/assignments", token,
		"ownership-oversized-reason", map[string]any{
			"owner_id": newOwnerID, "inventory_ids": []string{"identity/" + identityA},
			"reason": strings.Repeat("r", projections.MaxOwnershipAssignmentReasonLength+1),
		})
	if status != http.StatusBadRequest || servedOwnershipAssignmentEventCount(t, h) != 1 {
		t.Fatalf("oversized decision was not rejected before event append: status=%d body=%s events=%d",
			status, body, servedOwnershipAssignmentEventCount(t, h))
	}

	const neighborTenant = "22222222-2222-2222-2222-222222222275"
	registerServedTenantID(t, h, neighborTenant, "Ownership neighbor")
	neighborToken := seedScopedTokenSubject(t, h.store, neighborTenant, "neighbor@example.test", "owners:read", "owners:write")
	status, body = secretsReqKey(t, h, http.MethodPost, "/api/v1/ownership/assignments", neighborToken,
		"ownership-neighbor-borrow", request)
	if status != http.StatusUnprocessableEntity {
		t.Fatalf("neighbor borrowed owner/inventory authority: status=%d body=%s", status, body)
	}

	if err := h.srv.proj.Rebuild(ctx, h.log); err != nil {
		t.Fatalf("cold ownership-assignment rebuild: %v", err)
	}
	rebuiltAssignments, err := h.store.ListOwnershipAssignments(ctx, h.tenant)
	if err != nil || len(rebuiltAssignments) != 2 {
		t.Fatalf("rebuilt assignment projection = %+v err=%v", rebuiltAssignments, err)
	}
	for _, identityID := range []string{identityA, identityB} {
		identity, err := h.store.GetIdentity(ctx, h.tenant, identityID)
		if err != nil || identity.OwnerID != newOwnerID {
			t.Fatalf("rebuilt native owner for %s = %q err=%v, want %s", identityID, identity.OwnerID, err, newOwnerID)
		}
	}
}

func servedOwnershipAssignmentEventCount(t *testing.T, h *servedHarness) int {
	t.Helper()
	count := 0
	if err := h.log.Replay(context.Background(), 0, func(event events.Event) error {
		if event.TenantID == h.tenant && event.Type == projections.EventOwnershipAssigned {
			count++
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return count
}
