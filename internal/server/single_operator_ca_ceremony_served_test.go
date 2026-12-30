// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/config"
)

// TestServedSingleOperatorRunsRootCeremonyAlone: a tenant's only operator can
// run a root-CA creation ceremony that asks for two approvals once the tenant
// has turned single-operator mode on. Their own approval is refused without the
// explicit single_operator mark and refused while the mode is off; with both it
// stands for the whole threshold, is recorded as a single-operator approval,
// and the root is created. The recorded approval still holds at execution after
// a second operator joins; a second operator ends the standing for the next
// ceremony; and nobody but the opener can use the mark.
func TestServedSingleOperatorRunsRootCeremonyAlone(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	const soloSubject = "solo-ca@example.test"
	solo := seedScopedTokenSubject(t, h.store, h.tenant, soloSubject, "*")
	outsider := seedScopedTokenSubject(t, h.store, h.tenant, "outsider-ca@example.test", "issuers:write", "issuers:read")
	// With somebody else able to approve, a ceremony asks for no more than they can give.
	seedScopedTokenSubject(t, h.store, h.tenant, "second-outsider-ca@example.test", "issuers:write")

	spec := func(name string) map[string]any {
		return map[string]any{
			"common_name": name, "max_path_len": 1,
			"ttl_seconds":         int64((365 * 24 * time.Hour).Seconds()),
			"extended_key_usages": []string{"serverAuth"}, "signature_algorithm": "ecdsa-p256",
		}
	}
	approve := func(token, idem, ceremonyID string, single bool) (int, string) {
		t.Helper()
		var body any
		if single {
			body = map[string]any{"single_operator": true}
		}
		code, raw := doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/ceremonies/"+ceremonyID+"/approvals", token, idem, body)
		return code, string(raw)
	}
	setMode := func(enabled bool) {
		t.Helper()
		if _, err := h.srv.orch.SetSingleOperator(t.Context(), h.tenant, enabled, soloSubject); err != nil {
			t.Fatalf("set single-operator mode: %v", err)
		}
	}
	addMember := func(subject, role, idem string) {
		t.Helper()
		if st, body := secretsReqKey(t, h, http.MethodPut, "/api/v1/access/members/"+subject, solo, idem,
			map[string]any{"display_name": subject, "email": subject + "@solo.example.test", "roles": []string{role}, "source": "manual"}); st != http.StatusOK {
			t.Fatalf("add %s %s: %d %s", role, subject, st, body)
		}
	}

	rootSpec := spec("solo customer root")
	readPlan := func(token string, plan map[string]any, threshold int) api.CACeremonyPlanPreview {
		t.Helper()
		code, raw := doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/ceremonies/preview", token, "", map[string]any{
			"operation": "create_root", "threshold": threshold, "spec": plan, "find_existing_root": true,
		})
		var receipt api.CACeremonyPlanPreview
		if code != http.StatusOK || json.Unmarshal(raw, &receipt) != nil || len(receipt.RootReviewKey) != 64 || len(receipt.PreviewWrites) != 0 || len(receipt.PreviewExternalEffects) != 0 {
			t.Fatalf("read-only root recovery preview: status %d body %s", code, raw)
		}
		return receipt
	}
	first := readPlan(solo, rootSpec, 2)
	if first.ExistingRootCeremony != nil || readPlan(solo, rootSpec, 2).RootReviewKey != first.RootReviewKey {
		t.Fatal("the first request must have a stable retry key and no existing ceremony")
	}
	ceremony := createCACeremony(t, h, solo, "create_root", "", rootSpec, 2, "solo-root-ceremony")

	pending := readPlan(solo, rootSpec, 2)
	if got := pending.ExistingRootCeremony; got == nil || got.ID != ceremony.ID || got.Purpose != ceremony.Purpose || got.AuthorityID != "" || first.RootReviewKey == pending.RootReviewKey {
		t.Fatalf("pending recovery: %+v", pending)
	}
	for _, unrelated := range []api.CACeremonyPlanPreview{readPlan(outsider, rootSpec, 2), readPlan(solo, spec("another root"), 2), readPlan(solo, rootSpec, 3)} {
		if unrelated.ExistingRootCeremony != nil || unrelated.RootReviewKey == pending.RootReviewKey {
			t.Fatal("unrelated reviewer or plan saw the open ceremony")
		}
	}

	if code, body := approve(solo, "solo-plain", ceremony.ID, false); code != http.StatusConflict {
		t.Fatalf("own approval without the mark: %d %s; want today's 409 refusal", code, body)
	}
	if code, body := approve(solo, "solo-mode-off", ceremony.ID, true); code != http.StatusForbidden || !strings.Contains(body, "single-operator approval is not available") ||
		!strings.Contains(body, "has not turned single-operator mode on") {
		t.Fatalf("single-operator approval while the mode is off: %d %s", code, body)
	}

	setMode(true)
	if risks := strings.Join(readPlan(solo, rootSpec, 2).Risks, " "); !strings.Contains(risks, "single-operator") || !strings.Contains(risks, "one recorded approval") || strings.Contains(risks, "will require distinct") {
		t.Fatalf("eligible preview must explain the explicit exception: %s", risks)
	}
	// With the mode on, the refusal of the opener's own approval names the flag that approves alone.
	if code, body := approve(solo, "solo-plain-mode-on", ceremony.ID, false); code != http.StatusConflict || !strings.Contains(body, "--single-operator=true") {
		t.Fatalf("own approval without the mark while the mode is on: %d %s; want a 409 that names the way out", code, body)
	}
	addMember("viewer-solo-ca", "viewer", "solo-ca-viewer") // a viewer is not a second operator
	if code, body := approve(outsider, "outsider-mark", ceremony.ID, true); code != http.StatusForbidden || !strings.Contains(body, "single_operator is for the ceremony opener") {
		t.Fatalf("another subject using the mark: %d %s", code, body)
	}
	if code, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/authorities/roots", solo, "solo-root-early", map[string]any{
		"ceremony_id": ceremony.ID, "spec": rootSpec,
	}); code != http.StatusConflict {
		t.Fatalf("root before any approval: %d %s; want 409", code, body)
	}

	code, raw := approve(solo, "solo-approve", ceremony.ID, true)
	var got servedCACeremony
	if code != http.StatusOK || json.Unmarshal([]byte(raw), &got) != nil || got.Approvals != 2 || got.Threshold != 2 {
		t.Fatalf("single-operator ceremony approval: %d %s; want 200 standing for both approvals", code, raw)
	}
	checkRecorded := func(c servedCACeremony, status string) {
		t.Helper()
		if c.ID != ceremony.ID || c.Status != status || !c.QuorumMet || c.Approvals != 2 || c.Threshold != 2 ||
			c.RecordedApprovals == nil || *c.RecordedApprovals != 1 || !c.SoleOperator {
			t.Fatalf("%s ceremony must show one recorded single-operator approval satisfying threshold two: %+v", status, c)
		}
	}
	checkRecorded(got, "pending")
	var sole bool
	var custodian string
	if err := h.store.SystemPool().QueryRow(t.Context(),
		`SELECT sole_operator, custodian FROM ca_ceremony_approvals WHERE tenant_id = $1 AND ceremony_id = $2`,
		h.tenant, ceremony.ID).Scan(&sole, &custodian); err != nil || !sole || custodian != soloSubject {
		t.Fatalf("recorded approval: sole_operator=%v custodian=%q err=%v", sole, custodian, err)
	}

	// A second operator joins before the ceremony executes: the recorded
	// approval is trusted as the fact it was, and the root is created.
	addMember("second-operator-ca", "operator", "solo-ca-second")
	if risks := strings.Join(readPlan(solo, spec("another root"), 2).Risks, " "); strings.Contains(risks, "single-operator") || !strings.Contains(risks, "distinct custodian approvals") {
		t.Fatalf("new plans after the second operator joins must still require distinct custodians: %s", risks)
	}
	root := createRootCA(t, h, solo, ceremony.ID, rootSpec, "solo-root-create")
	if root.Kind != "root" || root.CertificatePEM == "" {
		t.Fatalf("root = %+v; want a created root", root)
	}

	completed := readPlan(solo, rootSpec, 2)
	if got := completed.ExistingRootCeremony; got == nil || got.ID != ceremony.ID || got.AuthorityID != root.ID || completed.RootReviewKey != pending.RootReviewKey {
		t.Fatalf("completed recovery: %+v", completed)
	}

	status, detail := doBearer(t, h.ts, http.MethodGet, "/api/v1/ca/ceremonies/"+ceremony.ID, solo, "", nil)
	var closed servedCACeremony
	if status != http.StatusOK || json.Unmarshal(detail, &closed) != nil {
		t.Fatalf("read completed ceremony: %d %s", status, detail)
	}
	checkRecorded(closed, "completed")
	status, body := doBearer(t, h.ts, http.MethodGet, "/api/v1/ca/ceremonies?status=completed", solo, "", nil)
	var page struct {
		Items []servedCACeremony `json:"items"`
	}
	if status != http.StatusOK || json.Unmarshal(body, &page) != nil || len(page.Items) != 1 {
		t.Fatalf("list completed ceremonies: %d %s", status, body)
	}
	checkRecorded(page.Items[0], "completed")

	status, selected := secretsReqKey(t, h, http.MethodPut, "/api/v1/setup/checklist/issuer", solo,
		"solo-select-created-root", map[string]string{"source": "private", "id": root.ID})
	var choice struct {
		Source string `json:"setup_issuer_source"`
		ID     string `json:"setup_issuer_id"`
	}
	if status != http.StatusOK || json.Unmarshal(selected, &choice) != nil || choice.Source != "private" || choice.ID != root.ID {
		t.Fatalf("select approved signer-backed root: %d %s; want private %s", status, selected, root.ID)
	}
	// With a second operator present the standing is gone for a new ceremony.
	next := createCACeremony(t, h, solo, "create_root", "", spec("solo second root"), 2, "solo-root-ceremony-2")
	if code, body := approve(solo, "solo-second-approve", next.ID, true); code != http.StatusForbidden || !strings.Contains(body, "single-operator approval is not available") {
		t.Fatalf("single-operator approval with a second operator present: %d %s", code, body)
	}
}

// TestServedSingleOperatorCeremonyRefusedUnderRegulatedGovernance: the mark is
// refused outright under ca.governance_mode: regulated.
func TestServedSingleOperatorCeremonyRefusedUnderRegulatedGovernance(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) { d.RegulatedGovernance = true })
	solo := seedScopedTokenSubject(t, h.store, h.tenant, "solo-reg@example.test", "*")
	// Model a retained setting after the deployment switches to regulated governance.
	if _, err := h.srv.orch.SetSingleOperator(t.Context(), h.tenant, true, "solo-reg@example.test"); err != nil {
		t.Fatal(err)
	}
	rootSpec := map[string]any{
		"common_name": "regulated root", "max_path_len": 1,
		"ttl_seconds":         int64((365 * 24 * time.Hour).Seconds()),
		"extended_key_usages": []string{"serverAuth"}, "signature_algorithm": "ecdsa-p256",
	}
	status, raw := doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/ceremonies/preview", solo, "", map[string]any{
		"operation": "create_root", "threshold": 2, "spec": rootSpec,
	})
	var preview api.CACeremonyPlanPreview
	if status != http.StatusOK || json.Unmarshal(raw, &preview) != nil || strings.Contains(strings.Join(preview.Risks, " "), "single-operator") || !strings.Contains(strings.Join(preview.Risks, " "), "distinct custodian approvals") {
		t.Fatalf("regulated preview must require distinct approvals: %d %s", status, raw)
	}
	ceremony := createCACeremony(t, h, solo, "create_root", "", rootSpec, 2, "reg-root-ceremony")
	code, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/ceremonies/"+ceremony.ID+"/approvals", solo, "reg-solo",
		map[string]any{"single_operator": true})
	if code != http.StatusForbidden || !strings.Contains(string(body), "not available under regulated governance") {
		t.Fatalf("single-operator ceremony approval under regulated governance: %d %s", code, body)
	}
}
