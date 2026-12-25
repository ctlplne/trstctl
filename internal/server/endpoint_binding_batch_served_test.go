// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/ca/digicert"
	"trstctl.com/trstctl/internal/ca/digicert/digicertfake"
	"trstctl.com/trstctl/internal/config"
)

// One preview reviews every site of a batch. A site that cannot be moved says why and does not
// stop the others, and a site that can be moved gets exactly the review that a single preview of
// its binding gives, so the fingerprint that authorizes it is the same.
func TestEndpointBindingBatchPreviewReviewsEachSiteAsItsOwnPreview(t *testing.T) {
	dc, err := digicertfake.NewServer()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(dc.Close)
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.LifecycleRenewBefore = 31 * 24 * time.Hour
		d.ExternalCAs = []ExternalCA{{
			ID: "corporate-digicert", Type: "digicert", Name: "Corporate DigiCert",
			CA: digicert.New("corporate-digicert", dc.URL(), []byte(dc.APIKey()), digicert.WithHTTPClient(&http.Client{Timeout: 5 * time.Second})),
		}}
	})
	tok := seedScopedToken(t, h.store, h.tenant,
		"owners:read", "owners:write", "identities:read", "identities:write",
		"certs:read", "certs:issue", "connectors:read", "connectors:write", "lifecycle:read", "secrets:read",
	)
	create := func(path string, request map[string]any) string {
		t.Helper()
		status, body := secretsReq(t, h, http.MethodPost, path, tok, request)
		if status != http.StatusCreated {
			t.Fatalf("create %s: status %d body %s", path, status, body)
		}
		var out struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(body, &out); err != nil || out.ID == "" {
			t.Fatalf("decode %s: %v %s", path, err, body)
		}
		return out.ID
	}
	owner := create("/api/v1/owners", map[string]any{"kind": "workload", "name": "batch-owner"})
	target := create("/api/v1/connectors/targets", map[string]any{
		"name": "arn:aws:acm:us-east-1:123456789012:certificate/batch", "connector": "aws-acm", "enabled": true,
		"config": map[string]any{"region": "us-east-1", "access_key_id": "AKIDTESTONLY", "secret_access_key_ref": "secret://connectors/aws-acm/batch"},
	})
	movable := map[string]any{
		"owner_id": owner, "identity_name": "moves.partner-lab.example.com", "target_id": target,
		"issuer": map[string]any{"source": "external", "id": "corporate-digicert"}, "reason": "leave the distrusted CA",
	}
	blocked := map[string]any{
		"owner_id": owner, "identity_name": "stuck.partner-lab.example.com", "target_id": "7c9e6679-7425-40de-944b-e07fc1f90ae7",
		"issuer": map[string]any{"source": "external", "id": "corporate-digicert"}, "reason": "leave the distrusted CA",
	}

	status, body := secretsReq(t, h, http.MethodPost, "/api/v1/lifecycle/endpoint-bindings/preview", tok, movable)
	if status != http.StatusOK {
		t.Fatalf("single preview: status %d body %s", status, body)
	}
	var single struct {
		RequestFingerprint string `json:"request_fingerprint"`
	}
	if err := json.Unmarshal(body, &single); err != nil {
		t.Fatal(err)
	}

	status, body = secretsReq(t, h, http.MethodPost, "/api/v1/lifecycle/endpoint-bindings/batch-preview", tok,
		map[string]any{"sites": []any{movable, blocked}})
	if status != http.StatusOK {
		t.Fatalf("batch preview: status %d body %s", status, body)
	}
	var batch struct {
		Movable int `json:"movable"`
		Blocked int `json:"blocked"`
		Items   []struct {
			IdentityName string `json:"identity_name"`
			Movable      bool   `json:"movable"`
			Reason       string `json:"reason"`
			NewKey       string `json:"new_key"`
			Preview      *struct {
				RequestFingerprint string `json:"request_fingerprint"`
			} `json:"preview"`
		} `json:"items"`
	}
	if err := json.Unmarshal(body, &batch); err != nil {
		t.Fatal(err)
	}
	if batch.Movable != 1 || batch.Blocked != 1 || len(batch.Items) != 2 {
		t.Fatalf("counts: %s", body)
	}
	if first := batch.Items[0]; !first.Movable || first.Preview == nil || first.Preview.RequestFingerprint != single.RequestFingerprint || first.NewKey == "" {
		t.Fatalf("a movable site did not get the review of its own preview: %s", body)
	}
	if second := batch.Items[1]; second.Movable || second.Reason == "" || second.Preview != nil || second.IdentityName != "stuck.partner-lab.example.com" {
		t.Fatalf("a blocked site did not say why: %s", body)
	}
	if status, _ := secretsReq(t, h, http.MethodPost, "/api/v1/lifecycle/endpoint-bindings/batch-preview", tok, map[string]any{"sites": []any{}}); status != http.StatusBadRequest {
		t.Fatalf("an empty batch: status %d", status)
	}
}
