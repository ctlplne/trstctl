// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"encoding/pem"
	"net/http"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
)

// The second person reads what they approve, also for a request made over the API; the
// requester's own attempt to approve is on record.
func TestServedApproverReadsAnAPIRequestAndSelfApprovalIsRecorded(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.RequireApproval = true
		d.RequiredApprovals = 1
	})
	rights := []string{string(authz.OwnersWrite), string(authz.IdentitiesWrite), string(authz.IdentitiesRead), string(authz.CertsIssue), string(authz.CertsRead), "approvals:review"}
	requester := seedScopedTokenSubject(t, h.store, h.tenant, "asks@example.test", rights...)
	reviewer := seedScopedTokenSubject(t, h.store, h.tenant, "decides@example.test", rights...)
	owner := servedCreateID(t, h, requester, "second-owner", "/api/v1/owners", map[string]any{"kind": "service", "name": "second-owner"})
	identity := servedCreateID(t, h, requester, "second-identity", "/api/v1/identities",
		map[string]any{"kind": "x509_certificate", "name": "read-me.example.test", "owner_id": owner})
	csr := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: buildServedCSR(t, "read-me.example.test")}))
	status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/identities/"+identity+"/transitions", requester, "second-issue",
		map[string]any{"to": "issued", "subject_csr_pem": csr})
	if status != http.StatusForbidden {
		t.Fatalf("request: %d %s", status, body)
	}
	status, body = secretsReq(t, h, http.MethodGet, "/api/v1/approval-requests", reviewer, nil)
	var list struct {
		Items []struct {
			ID     string `json:"id"`
			Digest string `json:"intent_digest"`
			Review *struct {
				EffectiveTTL int64 `json:"effective_ttl_seconds"`
				CSR          *struct {
					DNSNames []string `json:"dns_names"`
					Key      string   `json:"key_algorithm"`
				} `json:"csr_identifiers"`
			} `json:"certificate_review"`
		} `json:"items"`
	}
	if status != http.StatusOK || json.Unmarshal(body, &list) != nil || len(list.Items) != 1 {
		t.Fatalf("queue: %d %s", status, body)
	}
	review := list.Items[0].Review
	if review == nil || review.CSR == nil || len(review.CSR.DNSNames) != 1 || review.CSR.DNSNames[0] != "read-me.example.test" ||
		review.CSR.Key == "" || review.EffectiveTTL == 0 {
		t.Fatalf("the reviewer cannot read the request: %s", body)
	}
	status, body = secretsReqKey(t, h, http.MethodPost, "/api/v1/approval-requests/"+list.Items[0].ID+"/approvals", requester, "second-self",
		map[string]any{"intent_digest": list.Items[0].Digest})
	if status != http.StatusForbidden || !strings.Contains(string(body), "own request") {
		t.Fatalf("self approval: %d %s", status, body)
	}
	var recorded []projections.ApprovalSelfRefused
	if err := h.log.Replay(t.Context(), 0, func(e events.Event) error {
		if e.Type == projections.EventApprovalSelfRefused {
			var r projections.ApprovalSelfRefused
			if err := json.Unmarshal(e.Data, &r); err != nil {
				return err
			}
			recorded = append(recorded, r)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(recorded) != 1 || recorded[0].Approver != "asks@example.test" || !strings.Contains(recorded[0].Gate, list.Items[0].ID) {
		t.Fatalf("recorded refusals = %+v", recorded)
	}
}

// A proposed rule can be refused with a reason, and taken back by the person who proposed
// it; neither makes a rule.
func TestServedAProposedRuleCanBeRefusedOrTakenBack(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	rights := []string{string(authz.ProfilesRead), string(authz.ProfilesWrite)}
	proposer := seedScopedTokenSubject(t, h.store, h.tenant, "proposes@example.test", rights...)
	reviewer := seedScopedTokenSubject(t, h.store, h.tenant, "refuses@example.test", rights...)
	for _, end := range []struct{ name, token, decision string }{
		{"refused-rule", reviewer, "deny"}, {"withdrawn-rule", proposer, "withdraw"},
	} {
		status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/profiles", proposer, "propose-"+end.name,
			map[string]any{"name": end.name, "spec": map[string]any{"requires_approval": true, "max_validity": "24h"}})
		var parked struct {
			ID string `json:"approval_id"`
		}
		if status != http.StatusAccepted || json.Unmarshal(body, &parked) != nil || parked.ID == "" {
			t.Fatalf("propose: %d %s", status, body)
		}
		path := "/api/v1/profiles/approvals/" + parked.ID
		status, body = secretsReqKey(t, h, http.MethodPost, path+"/denials", end.token, "deny-"+end.name, map[string]any{"reason": "names too wide"})
		var record struct {
			State     string `json:"state"`
			Approvals []struct {
				Decision, Reason string
			} `json:"approvals"`
		}
		if status != http.StatusOK || json.Unmarshal(body, &record) != nil || record.State != "denied" || len(record.Approvals) != 1 ||
			record.Approvals[0].Decision != end.decision || record.Approvals[0].Reason != "names too wide" {
			t.Fatalf("%s: %d %s", end.name, status, body)
		}
		// A later approval changes nothing, and no rule of that name exists.
		status, body = secretsReqKey(t, h, http.MethodPost, path+"/approvals", reviewer, "late-"+end.name, nil)
		if status != http.StatusOK || !strings.Contains(string(body), `"state":"denied"`) {
			t.Fatalf("approval after refusal: %d %s", status, body)
		}
		if _, err := h.store.GetActiveProfile(t.Context(), h.tenant, end.name); err == nil {
			t.Fatalf("%s became a rule", end.name)
		}
	}
}
