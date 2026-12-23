// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/ca/digicert"
	"trstctl.com/trstctl/internal/ca/digicert/digicertfake"
	"trstctl.com/trstctl/internal/ca/vaultpki"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
)

func TestEndpointPreviewAndEnrollmentRejectUnusablePlatformLifetime(t *testing.T) {
	for _, tc := range []struct {
		name, ttl, source, denial string
	}{
		{"short platform", "2m", "platform", "leaves no usable lifetime after the 5m0s NotBefore backdate"},
		{"exact skew platform", "5m", "platform", "leaves no usable lifetime after the 5m0s NotBefore backdate"},
		// Two minutes of use, but the last third of seven minutes has begun before the
		// certificate is signed: it would be renewed at every check, and at its end.
		{"always due platform", "7m", "platform", "too short to renew without a gap"},
		{"usable platform", "9m", "platform", ""},
		{"short private", "2m", "private", "leaves no usable lifetime after the 5m0s NotBefore backdate"},
		{"usable private", "9m", "private", ""},
		{"external has own skew", "2m", "external", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			upstream, err := digicertfake.NewServer()
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(upstream.Close)
			// Vault PKI expresses lifetimes in seconds. Its short order must be
			// reviewable without a provider call or the platform CA's backdate.
			vault := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				t.Error("preview contacted the Vault PKI issuer")
				w.WriteHeader(http.StatusServiceUnavailable)
			}))
			t.Cleanup(vault.Close)
			h := newServedHarnessWithEventOptions(t, config.Protocols{}, []events.OpenOption{events.WithRequiredPrivacyEventPolicies()}, func(d *Deps) {
				d.ExternalCAs = []ExternalCA{
					{ID: "external-short", Type: "vaultpki", Name: "Vault PKI", CA: vaultpki.New(vaultpki.Config{Name: "external-short", BaseURL: vault.URL, Role: "web"}, vaultpki.WithHTTPClient(vault.Client()))},
					{ID: "external-days", Type: "digicert", Name: "DigiCert", CA: digicert.New("external-days", upstream.URL(), []byte(upstream.APIKey()))},
				}
				withAgentChannel(d)
				d.AgentClaimableJobKinds = []string{"endpoint.renew"}
				d.DefaultProfile = "endpoint-metadata"
			})
			registerServedTenant(t, h, "profile lifetime admission")
			token := seedScopedToken(t, h.store, h.tenant, "owners:write", "profiles:write", "connectors:write", "certs:issue", "issuers:write")
			create := func(path string, request any) string {
				t.Helper()
				code, body := secretsReq(t, h, http.MethodPost, path, token, request)
				if code != http.StatusCreated {
					t.Fatalf("create %s: %d %s", path, code, body)
				}
				var result struct {
					ID string `json:"id"`
				}
				if err := json.Unmarshal(body, &result); err != nil {
					t.Fatal(err)
				}
				return result.ID
			}
			create("/api/v1/profiles", map[string]any{"name": "endpoint-metadata", "spec": map[string]any{
				"max_validity": tc.ttl, "allowed_protocols": []string{"api"},
				"allowed_dns_suffixes": []string{"partner-lab.example.com"}, "allowed_key_algorithms": []string{"ECDSA"},
			}})
			owner := create("/api/v1/owners", map[string]any{"kind": "workload", "name": "Java application"})
			// Policy admission applies before connector-specific key packaging.
			// Use a file destination so this test needs no credential fixture.
			target := create("/api/v1/connectors/targets", map[string]any{
				"name": "Application TLS", "connector": "nginx", "enabled": true,
				"config": map[string]any{"executor": "agent", "required_agent_role": "host", "required_agent_id": seedDestinationHost(t, h.store, h.tenant),
					"cert_path": "/app/tls/server.crt", "key_path": "/app/tls/server.key",
					"verify_address": "127.0.0.1:8443", "verify_server_name": "java.partner-lab.example.com"},
			})
			issuerID := "trstctl-issuing-ca"
			if tc.source == "external" {
				issuerID = "external-short"
			}
			if tc.source == "private" {
				custodian := seedScopedTokenSubject(t, h.store, h.tenant, "lifetime-custodian", "issuers:write")
				spec := map[string]any{"common_name": "Lifetime private CA", "signature_algorithm": "ecdsa-p256", "ttl_seconds": 86400}
				ceremony := createCACeremony(t, h, token, "create_root", "", spec, 1, "lifetime-ceremony")
				approveCACeremony(t, h, custodian, ceremony.ID, 1, "lifetime-approve")
				issuerID = createRootCA(t, h, token, ceremony.ID, spec, "lifetime-root").ID
			}
			request := map[string]any{"owner_id": owner, "identity_name": "java.partner-lab.example.com", "target_id": target,
				"issuer": map[string]any{"source": tc.source, "id": issuerID}, "reason": "review exact profile"}
			code, body := secretsReq(t, h, http.MethodPost, "/api/v1/lifecycle/endpoint-bindings/preview", token, request)
			if tc.denial == "" {
				if code != http.StatusOK {
					t.Fatalf("allowed preview: %d %s", code, body)
				}
			} else {
				if code != http.StatusUnprocessableEntity || !strings.Contains(string(body), tc.denial) || !strings.Contains(string(body), "nothing was queued") {
					t.Fatalf("preview must refuse %s before issuance: %d %s", tc.denial, code, body)
				}
				assertUnusableProfileRecoveryProblem(t, body)
				request["preview_fingerprint"] = strings.Repeat("0", 64)
				code, body = secretsReq(t, h, http.MethodPost, "/api/v1/lifecycle/endpoint-bindings", token, request)
				if code != http.StatusUnprocessableEntity || !strings.Contains(string(body), tc.denial) || !strings.Contains(string(body), "nothing was queued") {
					t.Fatalf("direct execution must also refuse %s: %d %s", tc.denial, code, body)
				}
				assertUnusableProfileRecoveryProblem(t, body)
			}
			if tc.source == "external" {
				// The identical two-minute profile cannot be promised by a
				// DigiCert order. Check the preview and direct submission.
				request["issuer"] = map[string]string{"source": "external", "id": "external-days"}
				for _, path := range []string{"/api/v1/lifecycle/endpoint-bindings/preview", "/api/v1/lifecycle/endpoint-bindings"} {
					if path == "/api/v1/lifecycle/endpoint-bindings" {
						request["preview_fingerprint"] = strings.Repeat("0", 64)
					}
					code, body = secretsReq(t, h, http.MethodPost, path, token, request)
					if code != http.StatusUnprocessableEntity || !strings.Contains(string(body), "whole days") {
						t.Fatalf("DigiCert %s must refuse the two-minute profile: %d %s", path, code, body)
					}
				}
			}
			if _, found, err := h.store.FindIdentityByName(context.Background(), h.tenant, "java.partner-lab.example.com"); err != nil || found {
				t.Fatalf("preview/refusal created an identity: found=%v err=%v", found, err)
			}
			pending, err := orchestrator.NewOutbox(h.store).Pending(t.Context(), h.tenant)
			if err != nil {
				t.Fatal(err)
			}
			for _, entry := range pending {
				if entry.Destination == "ca.issue" || entry.Destination == "endpoint.renew" {
					t.Fatalf("preview/refusal queued issuance: %+v", entry.ID)
				}
			}
		})
	}
}

func TestRequesterIssuanceRejectsUnusableProfileBeforeQueue(t *testing.T) {
	for _, ttl := range []string{"2m", "7m"} {
		t.Run(ttl, func(t *testing.T) {
			h := newServedHarnessWithEventOptions(t, config.Protocols{}, []events.OpenOption{events.WithRequiredPrivacyEventPolicies()})
			registerServedTenant(t, h, "requester profile lifetime")
			token := seedScopedToken(t, h.store, h.tenant, "profiles:write", "owners:write", "identities:write", "certs:issue", "certs:read")
			create := func(path string, req any) string {
				t.Helper()
				code, body := secretsReq(t, h, http.MethodPost, path, token, req)
				if code != http.StatusCreated {
					t.Fatalf("create %s: %d %s", path, code, body)
				}
				var v struct {
					ID string `json:"id"`
				}
				if err := json.Unmarshal(body, &v); err != nil {
					t.Fatal(err)
				}
				return v.ID
			}
			create("/api/v1/profiles", map[string]any{"name": "requester-lifetime", "spec": map[string]any{"max_validity": ttl, "allowed_protocols": []string{"api"}}})
			owner := create("/api/v1/owners", map[string]any{"kind": "workload", "name": "Requester lifetime"})
			id := create("/api/v1/identities", map[string]any{"kind": "x509_certificate", "name": "requester-lifetime.example.test", "owner_id": owner, "attributes": map[string]string{"profile_name": "requester-lifetime"}})
			before, err := h.log.LastSequence(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			previewCode, previewBody := secretsReq(t, h, http.MethodPost, "/api/v1/identities/"+id+"/transitions/preview", token, map[string]any{"to": "issued", "reason": "review lifetime"})
			if ttl == "2m" {
				if previewCode != http.StatusUnprocessableEntity || !strings.Contains(string(previewBody), "leaves no usable lifetime") {
					t.Fatalf("unusable requester preview accepted: %d %s", previewCode, previewBody)
				}
			} else if previewCode != http.StatusOK {
				t.Fatalf("usable preview: %d %s", previewCode, previewBody)
			}
			code, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/identities/"+id+"/transitions", token, "lifetime-requester-issue", map[string]any{"to": "issued", "reason": "requester profile review", "subject_csr_pem": string(subjectCSR(t, "requester-lifetime.example.test"))})
			if ttl == "2m" {
				if code != http.StatusUnprocessableEntity || !strings.Contains(string(body), "leaves no usable lifetime") {
					t.Fatalf("unusable requester profile accepted: %d %s", code, body)
				}
				assertUnusableProfileRecoveryProblem(t, previewBody)
				assertUnusableProfileRecoveryProblem(t, body)
				after, err := h.log.LastSequence(t.Context())
				if err != nil || after != before {
					t.Fatalf("refusal appended work: %d -> %d %v", before, after, err)
				}
				pending, err := orchestrator.NewOutbox(h.store).Pending(t.Context(), h.tenant)
				if err != nil {
					t.Fatal(err)
				}
				for _, row := range pending {
					if row.Destination == "ca.issue" {
						t.Fatal("refusal queued signing")
					}
				}
				// Model a command admitted by an older binary through the real
				// orchestrator, retaining its exact immutable profile binding.
				requirement, err := h.srv.orch.ProfileApprovalRequirement(t.Context(), h.tenant, id)
				if err != nil {
					t.Fatal(err)
				}
				const legacyKey = "legacy-short-profile"
				if err := h.srv.orch.TransitionWithSubjectCSR(t.Context(), h.tenant, id, orchestrator.StateIssued, "previously accepted short profile", legacyKey, string(subjectCSR(t, "requester-lifetime.example.test")), requirement.IssuanceBinding()); err != nil {
					t.Fatal(err)
				}
				worker := orchestrator.NewOutbox(h.store, orchestrator.WithMaxAttempts(1))
				claimed, err := worker.DispatchOneScoped(t.Context(), h.srv.obHandler, orchestrator.DestinationScope{IncludePrefixes: []string{"ca.issue"}})
				if err != nil || !claimed {
					t.Fatalf("legacy dispatch: %v %v", claimed, err)
				}
				pending, err = worker.Pending(t.Context(), h.tenant)
				if err != nil {
					t.Fatal(err)
				}
				found := false
				for _, row := range pending {
					if row.IdempotencyKey == "transition:"+legacyKey {
						found = true
						if row.Status != "failed" || row.LastError != "certificate_profile_validity_refused" {
							t.Errorf("legacy refusal lost diagnosis: status=%s class=%s", row.Status, row.LastError)
						}
					}
				}
				if !found {
					t.Fatal("missing legacy refusal")
				}
				code, body = secretsReq(t, h, http.MethodGet, "/api/v1/identities/"+id+"/issuance-result?request_key="+legacyKey, token, nil)
				var outcome struct {
					State string `json:"state"`
					Retry struct {
						Allowed bool   `json:"allowed"`
						Reason  string `json:"reason"`
					} `json:"retry"`
				}
				if err := json.Unmarshal(body, &outcome); err != nil {
					t.Fatal(err)
				}
				if code != http.StatusOK || outcome.State != "failed" || outcome.Retry.Allowed || !strings.Contains(outcome.Retry.Reason, "pinned") || !strings.Contains(outcome.Retry.Reason, "backdate") {
					t.Fatalf("legacy recovery lacks actionable refusal: %d %s", code, body)
				}

				return
			}
			if code != http.StatusOK {
				t.Fatalf("usable requester refused: %d %s", code, body)
			}
			if err := h.srv.Drain(t.Context()); err != nil {
				t.Fatalf("usable profile signing: %v", err)
			}
			code, body = secretsReq(t, h, http.MethodGet, "/api/v1/certificates", token, nil)
			if code != http.StatusOK || !strings.Contains(string(body), "requester-lifetime.example.test") {
				t.Fatalf("usable profile produced no certificate: %d %s", code, body)
			}
		})
	}
}

func assertUnusableProfileRecoveryProblem(t *testing.T, raw []byte) {
	t.Helper()
	var p struct {
		Retryable *bool  `json:"retryable"`
		Recovery  string `json:"recovery_required"`
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		t.Fatal(err)
	}
	if p.Retryable == nil || *p.Retryable || p.Recovery != "new_issuance_request" {
		t.Fatalf("permanently pinned lifetime refusal lacks machine-readable recovery: %s", raw)
	}
}

func TestIdentityLifecycleRefusesIncompatibleDefaultProfileBeforeAppend(t *testing.T) {
	h := newServedHarnessWithEventOptions(t, config.Protocols{}, []events.OpenOption{events.WithRequiredPrivacyEventPolicies()}, func(d *Deps) {
		d.DefaultProfile = "acme-only-default"
	})
	registerServedTenant(t, h, "incompatible lifecycle profile")
	token := seedScopedToken(t, h.store, h.tenant, "profiles:write", "owners:write", "identities:write", "identities:read", "certs:issue")
	create := func(path string, request any) string {
		t.Helper()
		code, body := secretsReq(t, h, http.MethodPost, path, token, request)
		if code != http.StatusCreated {
			t.Fatalf("create %s: %d %s", path, code, body)
		}
		var result struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(body, &result); err != nil || result.ID == "" {
			t.Fatalf("decode %s: %v %s", path, err, body)
		}
		return result.ID
	}
	create("/api/v1/profiles", map[string]any{"name": "acme-only-default", "spec": map[string]any{
		"max_validity": "720h", "allowed_protocols": []string{"acme"},
		"allowed_dns_suffixes": []string{"acme.example.test"}, "allowed_key_algorithms": []string{"ECDSA"},
	}})
	owner := create("/api/v1/owners", map[string]any{"kind": "workload", "name": "Lifecycle profile refusal"})
	id := create("/api/v1/identities", map[string]any{"kind": "x509_certificate", "name": "api.example.test", "owner_id": owner})
	before, err := h.log.LastSequence(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	path := "/api/v1/identities/" + id + "/transitions"
	request := map[string]any{"to": "issued", "reason": "review ACME-only profile"}
	// The preview reports the refusal in its plan and execution answers 409
	// profile_refused (docs/guides/profile-authoring.md), both naming the
	// profile and what it forbids.
	expectProfileRefusal(t, h, token, path, "acme-only", request, `profile "acme-only-default" v1 does not permit enrollment protocol "api"`)
	after, err := h.log.LastSequence(t.Context())
	if err != nil || after != before {
		t.Fatalf("profile refusal appended an event: %d -> %d, %v", before, after, err)
	}
	code, body := secretsReq(t, h, http.MethodGet, "/api/v1/identities/"+id, token, nil)
	if code != http.StatusOK || !strings.Contains(string(body), `"status":"requested"`) {
		t.Fatalf("profile refusal changed identity: %d %s", code, body)
	}
	jobs, err := orchestrator.NewOutbox(h.store).Pending(t.Context(), h.tenant)
	if err != nil {
		t.Fatal(err)
	}
	for _, job := range jobs {
		if job.Destination == "ca.issue" {
			t.Fatal("profile refusal queued CA issuance")
		}
	}

	// A profile that permits API enrollment can still refuse the identity's
	// DNS name. The signer would use that name for the fallback CSR, so both
	// lifecycle entry points must reject it before appending the transition.
	create("/api/v1/profiles", map[string]any{"name": "api-other-name", "spec": map[string]any{
		"max_validity": "720h", "allowed_protocols": []string{"api"},
		"allowed_dns_suffixes": []string{"permitted.example.test"}, "allowed_key_algorithms": []string{"ECDSA"},
	}})
	nameID := create("/api/v1/identities", map[string]any{
		"kind": "x509_certificate", "name": "outside.example.test", "owner_id": owner,
		"attributes": map[string]any{"profile_name": "api-other-name"},
	})
	before, err = h.log.LastSequence(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	path = "/api/v1/identities/" + nameID + "/transitions"
	request = map[string]any{"to": "issued", "reason": "review DNS constraint"}
	expectProfileRefusal(t, h, token, path, "name-constraint", request, `profile "api-other-name" v1 does not permit DNS SAN "outside.example.test"`)
	after, err = h.log.LastSequence(t.Context())
	if err != nil || after != before {
		t.Fatalf("DNS constraint refusal appended an event: %d -> %d, %v", before, after, err)
	}
	code, body = secretsReq(t, h, http.MethodGet, "/api/v1/identities/"+nameID, token, nil)
	if code != http.StatusOK || !strings.Contains(string(body), `"status":"requested"`) {
		t.Fatalf("DNS constraint refusal changed identity: %d %s", code, body)
	}
}

// expectProfileRefusal checks both lifecycle entry points for a transition the
// certificate profile refuses before anything is recorded: the preview returns
// a plan that is not ready and carries the refusal, and execution answers 409
// with code profile_refused. Both name the profile and what it forbids.
func expectProfileRefusal(t *testing.T, h *servedHarness, token, path, key string, request map[string]any, want string) {
	t.Helper()
	code, body := secretsReqKey(t, h, http.MethodPost, path+"/preview", token, key+"-preview", request)
	var plan struct {
		Ready          bool   `json:"ready"`
		ProfileRefused bool   `json:"profile_refused"`
		ProfileRefusal string `json:"profile_refusal"`
	}
	if code != http.StatusOK || json.Unmarshal(body, &plan) != nil || plan.Ready || !plan.ProfileRefused || !strings.Contains(plan.ProfileRefusal, want) {
		t.Fatalf("preview = %d %s, want a plan that is not ready reporting %s", code, body, want)
	}
	code, body = secretsReqKey(t, h, http.MethodPost, path, token, key, request)
	var problem struct {
		Detail string `json:"detail"`
		Code   string `json:"code"`
	}
	if code != http.StatusConflict || json.Unmarshal(body, &problem) != nil || problem.Code != "profile_refused" || !strings.Contains(problem.Detail, want) {
		t.Fatalf("transition = %d %s, want 409 profile_refused reporting %s", code, body, want)
	}
}
