// SPDX-License-Identifier: BUSL-1.1

package adcsforests

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/crypto/jose"
	"trstctl.com/trstctl/internal/orchestrator"
)

// A certificate seen only in the issuing CA's ledger has no installed site
// and no issuer move. A site lookup cannot protect its identity or requester.
func TestADCSForestResponseScopeWithoutInventory(t *testing.T) {
	w := scheduledWorld(t)
	f := w.forest("alpha", "a.example", configA)
	const serial = "07abcd"
	w.read(f.ID, report(configA, serial, w.clock.Add(24*time.Hour)))
	plan := ProgramRequest{Name: "Unplaced certificates", Windows: []Window{{Wave: 1, From: w.clock, Until: w.clock.Add(time.Hour)}},
		Groups: []Group{{ForestID: f.ID, CAConfig: configA, IssuerSource: "private", IssuerID: "new-ca", Approver: "anna", Wave: 1}}}
	id, err := w.s.SaveProgram(as(w.ctx, "operator"), w.tenant, uuid.NewString(), uuid.NewString(), plan, rights(authz.CertsIssue, authz.CertsRead))
	if err != nil {
		t.Fatal(err)
	}
	caller := authz.Principal{TenantID: w.tenant, Subject: "anna"}
	handler := api.New(w.st, orchestrator.NewIdempotency(w.st), orchestrator.NewOrchestrator(w.log, w.st, nil), api.WithADCSForests(w.s),
		api.WithPrincipalResolver(func(*http.Request) (authz.Principal, error) { return caller, nil }))
	send := func(path string, body any, key string, want int, grants ...authz.Permission) []byte {
		t.Helper()
		caller.Grants = []authz.Grant{{Role: authz.Role{Name: "custom", Permissions: grants}, Scope: authz.Scope{TenantID: w.tenant}}}
		method := http.MethodGet
		var data []byte
		if body != nil {
			method = http.MethodPost
			b, err := json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			data = b
		}
		req := httptest.NewRequest(method, "/api/v1/adcs-forests/programs/"+id+path, bytes.NewReader(data))
		if body != nil {
			req.Header.Set("Idempotency-Key", key)
			req.Header.Set("Content-Type", "application/json")
		}
		out := httptest.NewRecorder()
		handler.ServeHTTP(out, req)
		if out.Code != want {
			t.Errorf("%s %s with %v got %d, want %d", method, path, grants, out.Code, want)
		}
		if want == 403 {
			for _, part := range []string{serial, "web01", "svc-web", "signed", "table"} {
				if bytes.Contains(out.Body.Bytes(), []byte(part)) {
					t.Errorf("denial for %s included certificate data", path)
					break
				}
			}
		}
		return out.Body.Bytes()
	}
	retirement := func() Remaining {
		t.Helper()
		raw := send("/retirement", nil, "", 200, authz.DiscoveryRead, authz.CertsRead)
		var answer Retirement
		if err := json.Unmarshal(raw, &answer); err != nil || len(answer.Authorities) != 1 || len(answer.Authorities[0].Remaining) != 1 {
			t.Fatalf("missing ledger record: %v", err)
		}
		return answer.Authorities[0].Remaining[0]
	}
	send("/retirement", nil, "", 403, authz.DiscoveryRead)
	send("/retirement", nil, "", 403, authz.CertsRead)
	row := retirement()
	if row.Serial != serial || row.CommonName != "web01" || row.Requester != `CORP\svc-web` || len(row.Places) != 0 {
		t.Fatalf("expected one unplaced certificate, got %+v", row)
	}
	send("/evidence", nil, "", 403, authz.AuditRead)
	send("/evidence", nil, "", 403, authz.CertsRead)
	raw := send("/evidence", nil, "", 200, authz.AuditRead, authz.CertsRead)
	var signed Evidence
	if err := json.Unmarshal(raw, &signed); err != nil || signed.Table == "" {
		t.Fatalf("missing evidence table: %v", err)
	}
	keys, err := w.signer.PublicJWKS()
	if err != nil {
		t.Fatal(err)
	}
	public, err := jose.ParseJWKSet(keys)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := public.VerifyArtifact(signed.Signed, jose.ArtifactADCSForestsEvidence); err != nil {
		t.Fatal(err)
	}

	key := uuid.NewString()
	accept := ExceptionRequest{ForestID: f.ID, Authority: configA, Serial: serial, Reason: "legacy client requires a transition"}
	send("/exceptions", accept, key, 403, authz.CertsIssue)
	send("/retirement", RetireRequest{ForestID: f.ID, Authority: configA}, uuid.NewString(), 403, authz.CertsIssue)
	if retirement().Accepted != "" {
		t.Error("a rejected request recorded an exception")
	}
	receipt := send("/exceptions", accept, key, 200, authz.CertsIssue, authz.CertsRead)
	if !bytes.Equal(receipt, send("/exceptions", accept, key, 200, authz.CertsIssue, authz.CertsRead)) {
		t.Error("the same approval did not replay its original receipt")
	}
	changed := accept
	changed.Reason = "a different exception"
	conflict := send("/exceptions", changed, key, 409, authz.CertsIssue, authz.CertsRead)
	if !bytes.Contains(conflict, []byte("Idempotency-Key")) {
		t.Error("changing the approval reason did not raise an idempotency conflict")
	}
	if retirement().Accepted != accept.Reason {
		t.Error("the authorized approval was not recorded")
	}
	// Losing the read permission also stops replay of an old response.
	send("/exceptions", accept, key, 403, authz.CertsIssue)
}
