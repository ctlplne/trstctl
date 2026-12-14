// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/orchestrator"
)

func TestServedFirstLeafResultReportsExhaustedDelivery(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	token := seedScopedToken(t, h.store, h.tenant, "owners:write", "identities:write", "certs:read", "certs:issue")
	owner := servedCreateID(t, h, token, "failed-leaf-owner", "/api/v1/owners", map[string]any{
		"kind": "workload", "name": "failed-leaf", "email": "owner@example.test",
		"application_id": "failed-leaf", "environment": "test",
	})
	id := servedCreateID(t, h, token, "failed-leaf-identity", "/api/v1/identities", map[string]any{
		"kind": "x509_certificate", "name": "failed-leaf.example.test", "owner_id": owner,
	})
	const requestKey = "failed-leaf-transition"
	status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/identities/"+id+"/transitions", token, requestKey, map[string]any{
		"to": "issued", "reason": "exercise terminal delivery evidence",
	})
	if status != http.StatusOK {
		t.Fatalf("accept issuance: %d %s", status, body)
	}
	var accepted struct{ Status string }
	if json.Unmarshal(body, &accepted) != nil || accepted.Status != "issuing" {
		t.Errorf("accepted request status=%q, want issuing until the certificate exists", accepted.Status)
	}
	assertServedIssuanceStatus(t, h, id, "issuing")
	// The actual worker claims and exhausts the real tenant outbox command.
	// The injected pre-I/O failure avoids contacting a CA; no status row is
	// rewritten to manufacture a failure and no certificate is fabricated.
	box := orchestrator.NewOutbox(h.store, orchestrator.WithMaxAttempts(1))
	delivered, err := box.DispatchOneScoped(t.Context(), orchestrator.HandlerFunc(func(_ context.Context, m orchestrator.Message) error {
		if m.TenantID != h.tenant || m.IdempotencyKey != "transition:"+requestKey || m.Attempts != 1 {
			t.Errorf("wrong issuance command delivered: tenant=%s key=%s attempts=%d", m.TenantID, m.IdempotencyKey, m.Attempts)
		}
		return errors.New("private-provider-diagnostic-must-not-be-returned")
	}), orchestrator.DestinationScope{IncludePrefixes: []string{"ca.issue"}})
	if err != nil || !delivered {
		t.Fatalf("exhaust real command: %t %v", delivered, err)
	}
	assertServedIssuanceStatus(t, h, id, "issuance_failed")
	before, err := h.log.LastSequence(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	path := "/api/v1/identities/" + id + "/issuance-result?request_key=" + requestKey
	for range 2 {
		status, body = secretsReq(t, h, http.MethodGet, path, token, nil)
		var result struct {
			State       string          `json:"state"`
			Certificate json.RawMessage `json:"certificate"`
			PEM         string          `json:"certificate_pem"`
			Delivery    struct {
				Status   string `json:"status"`
				Attempts int    `json:"attempts"`
			} `json:"delivery"`
		}
		if err := json.Unmarshal(body, &result); err != nil || status != http.StatusOK || result.State != "failed" ||
			result.Delivery.Status != "failed" || result.Delivery.Attempts != 1 || len(result.Certificate) != 0 || result.PEM != "" {
			t.Fatalf("terminal command still appears pending: %d %s err=%v", status, body, err)
		}
		if strings.Contains(string(body), "private-provider-diagnostic") {
			t.Fatal("result leaked the receiver diagnostic")
		}
	}
	if code, raw := secretsReqKey(t, h, http.MethodPost, "/api/v1/identities/"+id+"/transitions", token,
		"deploy-with-exhausted-issuance", map[string]string{"to": "deployed"}); code != http.StatusConflict ||
		!strings.Contains(string(raw), "certificate") || strings.Contains(string(raw), "private-provider-diagnostic") {
		t.Fatalf("deploy after failed issuance returned %d, want 409 with a safe explanation", code)
	}
	if after, err := h.log.LastSequence(t.Context()); err != nil || before != after {
		t.Fatalf("reading failure changed source history: %d -> %d, %v", before, after, err)
	}
	// Deliberate missing-bookkeeping fixture: absence cannot become an
	// assertion that a command is queued, nor authorize another mutation.
	if err := h.store.WithTenant(t.Context(), h.tenant, func(tx pgx.Tx) error {
		_, err := tx.Exec(t.Context(), `DELETE FROM outbox WHERE tenant_id=$1 AND idempotency_key=$2`, h.tenant, "transition:"+requestKey)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	status, body = secretsReq(t, h, http.MethodGet, path, token, nil)
	var missing struct {
		State    string          `json:"state"`
		Delivery json.RawMessage `json:"delivery"`
	}
	if err := json.Unmarshal(body, &missing); err != nil || status != http.StatusOK || missing.State != "unavailable" || len(missing.Delivery) != 0 {
		t.Fatalf("missing command misreported: %d %s, %v", status, body, err)
	}
	assertServedIssuanceStatus(t, h, id, "issuance_unconfirmed")
}

func TestServedFirstLeafCompletedWorkerWithoutResultStopsPolling(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	token := seedScopedToken(t, h.store, h.tenant, "owners:write", "identities:write", "certs:read", "certs:issue")
	owner := servedCreateID(t, h, token, "no-leaf-owner", "/api/v1/owners", map[string]any{"kind": "workload", "name": "no-leaf"})
	id := servedCreateID(t, h, token, "no-leaf-id", "/api/v1/identities", map[string]any{
		"kind": "x509_certificate", "name": "no-leaf.example.test", "owner_id": owner,
	})
	code, _ := secretsReqKey(t, h, http.MethodPost, "/api/v1/identities/"+id+"/transitions", token, "no-leaf", map[string]any{"to": "issued"})
	if code != http.StatusOK {
		t.Fatalf("accept request: %d", code)
	}
	// Acknowledge the job without performing signing or creating a child job.
	box := orchestrator.NewOutbox(h.store)
	done, err := box.DispatchOneScoped(t.Context(), orchestrator.HandlerFunc(func(_ context.Context, m orchestrator.Message) error {
		if m.IdempotencyKey != "transition:no-leaf" || m.TenantID != h.tenant {
			t.Error("wrong job acknowledged")
		}
		return nil
	}), orchestrator.DestinationScope{IncludePrefixes: []string{"ca.issue"}})
	if err != nil || !done {
		t.Fatalf("complete worker: %t %v", done, err)
	}
	assertServedIssuanceStatus(t, h, id, "issuance_unconfirmed")
	code, body := secretsReq(t, h, http.MethodGet, "/api/v1/identities/"+id+"/issuance-result?request_key=no-leaf", token, nil)
	var result struct {
		State       string
		Delivery    struct{ Status string }
		Certificate json.RawMessage
		Retry       json.RawMessage
	}
	if code != http.StatusOK || json.Unmarshal(body, &result) != nil || result.State != "unavailable" || result.Delivery.Status != "delivered" || len(result.Certificate)+len(result.Retry) != 0 {
		t.Fatalf("worker receipt without signing proof: HTTP %d, result %q, worker %q", code, result.State, result.Delivery.Status)
	}
}

func TestServedFirstLeafRecordedCertificateSurvivesLateDeliveryFailure(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	token := seedScopedToken(t, h.store, h.tenant, "owners:write", "identities:write", "certs:read", "certs:issue")
	owner := servedCreateID(t, h, token, "late-failure-owner", "/api/v1/owners", map[string]any{
		"kind": "workload", "name": "late-failure", "email": "owner@example.test",
		"application_id": "late-failure", "environment": "test",
	})
	id := servedCreateID(t, h, token, "late-failure-identity", "/api/v1/identities", map[string]any{
		"kind": "x509_certificate", "name": "late-failure.example.test", "owner_id": owner,
	})
	const requestKey = "late-failure-transition"
	status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/identities/"+id+"/transitions", token, requestKey, map[string]any{
		"to": "issued", "subject_csr_pem": string(subjectCSR(t, "late-failure.example.test")),
	})
	if status != http.StatusOK {
		t.Fatalf("accept issuance: %d %s", status, body)
	}
	box := orchestrator.NewOutbox(h.store, orchestrator.WithMaxAttempts(1))
	delivered, err := box.DispatchOneScoped(t.Context(), orchestrator.HandlerFunc(func(ctx context.Context, m orchestrator.Message) error {
		if err := h.srv.obHandler.Deliver(ctx, m); err != nil {
			return err
		}
		// The real signer and orchestrator recorded the certificate; simulate
		// a failure immediately before the worker acknowledges delivery.
		return errors.New("late acknowledgment failure")
	}), orchestrator.DestinationScope{IncludePrefixes: []string{"ca.issue"}})
	if err != nil || !delivered {
		t.Fatalf("late failure: %t %v", delivered, err)
	}
	status, body = secretsReq(t, h, http.MethodGet, "/api/v1/identities/"+id+"/issuance-result?request_key="+requestKey, token, nil)
	var result struct {
		State    string `json:"state"`
		PEM      string `json:"certificate_pem"`
		Delivery struct {
			Status   string `json:"status"`
			Attempts int    `json:"attempts"`
		} `json:"delivery"`
	}
	if err := json.Unmarshal(body, &result); err != nil || status != http.StatusOK || result.State != "issued" || !strings.HasPrefix(result.PEM, "-----BEGIN CERTIFICATE-----") || result.Delivery.Status != "failed" || result.Delivery.Attempts != 1 {
		t.Fatalf("late failure hid the actual public certificate: %d %s, %v", status, body, err)
	}
	originalPEM := result.PEM
	assertServedIssuanceStatus(t, h, id, "issued")
	status, body = secretsReqKey(t, h, http.MethodPost, "/api/v1/identities/"+id+"/issuance-retry", token, "late-failure-recovery", map[string]any{
		"request_key": requestKey, "reason": "recover the retained certificate without signing another",
	})
	if status != http.StatusAccepted {
		t.Fatalf("grant retained-result recovery: %d %s", status, body)
	}
	status, body = secretsReqKey(t, h, http.MethodPost, "/api/v1/identities/"+id+"/transitions", token, "late-failure-stop", map[string]any{"to": "revoked", "reason": "keyCompromise"})
	if status != http.StatusOK {
		t.Fatalf("stop retained-result recovery: %d %s", status, body)
	}
	did, err := box.DispatchOneScoped(t.Context(), h.srv.obHandler, orchestrator.DestinationScope{IncludePrefixes: []string{"ca.issue"}})
	if err != nil || did {
		t.Fatalf("canceled retained-result work was claimable: %t %v", did, err)
	}
	assertPublicResult := func(wantCertificateStatus string) {
		t.Helper()
		status, body = secretsReq(t, h, http.MethodGet, "/api/v1/identities/"+id+"/issuance-result?request_key="+requestKey, token, nil)
		var cancelled struct {
			State       string `json:"state"`
			PEM         string `json:"certificate_pem"`
			Certificate struct {
				Status string `json:"status"`
			} `json:"certificate"`
			Delivery struct {
				Status   string `json:"status"`
				Attempts int    `json:"attempts"`
			} `json:"delivery"`
			Retry *struct {
				Allowed bool   `json:"allowed"`
				Reason  string `json:"reason"`
			} `json:"retry"`
		}
		if err := json.Unmarshal(body, &cancelled); err != nil || status != http.StatusOK || cancelled.State != "issued" || cancelled.PEM != originalPEM || cancelled.Certificate.Status != wantCertificateStatus || cancelled.Delivery.Status != "cancelled" || cancelled.Delivery.Attempts != 1 || cancelled.Retry == nil || cancelled.Retry.Allowed || cancelled.Retry.Reason == "" {
			t.Fatalf("cancellation hid the current public result or allowed retry: %d %s err=%v", status, body, err)
		}
	}
	// Stopping identity work does not invent CA acceptance. Publication records
	// certificate revocation asynchronously, while the public result stays readable.
	assertPublicResult("active")
	did, err = box.DispatchOneScoped(t.Context(), h.srv.obHandler, orchestrator.DestinationScope{IncludePrefixes: []string{"revocation.publish"}})
	if err != nil || !did {
		t.Fatalf("publish retained-result revocation: %t %v", did, err)
	}
	assertPublicResult("revoked")
}
