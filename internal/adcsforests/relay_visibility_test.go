// SPDX-License-Identifier: BUSL-1.1

package adcsforests

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/policy"
)

type denyRelayDetails struct{ active bool }

func (d *denyRelayDetails) EvaluateDeny(_ context.Context, in policy.ABACInput) (policy.ABACDecision, error) {
	return policy.ABACDecision{Deny: d.active && in.Permission == string(authz.AgentsRead)}, nil
}

// Losing just agents:read must hide the relay on retries without changing
// the original receipt or repeating the command.
func TestForestRelayVisibilityOnMutationReplay(t *testing.T) {
	w := scheduledWorld(t)
	f := w.forest("alpha", "a.example", configA)
	if _, err := w.s.RemoveForest(as(w.ctx, "operator"), w.tenant, f.ID); err != nil {
		t.Fatal(err)
	}
	deny := &denyRelayDetails{}
	caller := authz.Principal{TenantID: w.tenant, Subject: "operator"}
	handler := api.New(w.st, orchestrator.NewIdempotency(w.st), orchestrator.NewOrchestrator(w.log, w.st, nil),
		api.WithADCSForests(w.s), api.WithABACDenyOverlay(deny, nil, nil),
		api.WithPrincipalResolver(func(*http.Request) (authz.Principal, error) { return caller, nil }))
	const base = "/api/v1/adcs-forests/forests"
	check := func(method, path string, body any, status int) ForestView {
		t.Helper()
		key := uuid.NewString()
		var data []byte
		if body != nil {
			var err error
			data, err = json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
		}
		send := func(allowRead, policyDeny bool) []byte {
			t.Helper()
			perms := []authz.Permission{authz.DiscoveryWrite}
			if allowRead {
				perms = append(perms, authz.AgentsRead)
			}
			caller.Grants = []authz.Grant{{Role: authz.Role{Name: "custom", Permissions: perms}, Scope: authz.Scope{TenantID: w.tenant}}}
			deny.active = policyDeny
			req := httptest.NewRequest(method, path, bytes.NewReader(data))
			req.Header.Set("Idempotency-Key", key)
			req.Header.Set("Content-Type", "application/json")
			out := httptest.NewRecorder()
			handler.ServeHTTP(out, req)
			if out.Code != status {
				t.Fatalf("%s %s got HTTP %d, want %d", method, path, out.Code, status)
			}
			var view ForestView
			raw := out.Body.Bytes()
			if err := json.Unmarshal(raw, &view); err != nil || view.ID == "" || view.Name != f.Name || view.SourceID != f.SourceID {
				t.Fatalf("%s %s lost forest data: %v", method, path, err)
			}
			if allowRead && !policyDeny {
				if view.RelayID != f.RelayID || view.RelayID == "" {
					t.Fatalf("%s %s authorized response omitted its relay", method, path)
				}
			} else if bytes.Contains(raw, []byte(f.RelayID)) || bytes.Contains(raw, []byte(`"relay_id"`)) {
				t.Errorf("%s %s disclosed relay on replay (agents:read=%t, policy denial=%t)", method, path, allowRead, policyDeny)
			}
			return raw
		}
		original := send(true, false)
		send(false, false)
		send(true, true)
		if !bytes.Equal(original, send(true, false)) {
			t.Fatalf("%s %s rewrote the original answer", method, path)
		}
		var view ForestView
		if err := json.Unmarshal(original, &view); err != nil {
			t.Fatal(err)
		}
		return view
	}
	added := check(http.MethodPost, base, ForestRequest{Name: f.Name, DNSName: f.DNSName, SourceID: f.SourceID, CAConfigs: f.CAConfigs}, http.StatusCreated)
	path := base + "/" + added.ID
	check(http.MethodPost, path+"/schedule", map[string]bool{"enabled": true}, http.StatusOK)
	check(http.MethodPost, path+"/read", nil, http.StatusAccepted)
	check(http.MethodDelete, path, nil, http.StatusOK)
	w.expectReads(1)
}
