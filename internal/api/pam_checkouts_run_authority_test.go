// SPDX-License-Identifier: BUSL-1.1

package api_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/orchestrator"
)

type checkoutRunAuthorityRecorder struct {
	api.PAMService
	reached []string
}

func (r *checkoutRunAuthorityRecorder) RequestPAMCheckout(context.Context, string, string, api.PAMCheckoutRequest) (api.PAMCheckoutReview, error) {
	r.reached = append(r.reached, "request")
	return api.PAMCheckoutReview{}, nil
}

func (r *checkoutRunAuthorityRecorder) RevealPAMCheckout(context.Context, string, string, string, api.PAMCheckoutRevealRequest) (*api.PAMCheckoutReveal, error) {
	r.reached = append(r.reached, "reveal")
	return &api.PAMCheckoutReveal{}, nil
}

func (r *checkoutRunAuthorityRecorder) CheckInPAMCheckout(context.Context, string, string, string) (api.PAMCheckout, error) {
	r.reached = append(r.reached, "checkin")
	return api.PAMCheckout{}, nil
}

func (r *checkoutRunAuthorityRecorder) ListPAMCheckouts(context.Context, string) ([]api.PAMCheckout, error) {
	return nil, nil
}

func (r *checkoutRunAuthorityRecorder) GetPAMCheckout(context.Context, string, string) (api.PAMCheckout, error) {
	return api.PAMCheckout{RequestedBy: "operator"}, nil
}

func TestCheckoutMutationsRequireDirectPrincipal(t *testing.T) {
	const tenant = "11111111-1111-4111-8111-111111111111"
	grant := []authz.Grant{{Role: authz.Role{Name: "checkout", Permissions: []authz.Permission{authz.AccessSessionsOpen}}, Scope: authz.Scope{TenantID: tenant}}}
	for _, tc := range []struct {
		name      string
		principal authz.Principal
		want      int
	}{
		{"operator", authz.Principal{TenantID: tenant, Subject: "operator", Grants: grant}, http.StatusAccepted},
		{"bundle run", authz.Principal{TenantID: tenant, Subject: "operator", Grants: grant, RunID: uuid.NewString()}, http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			recorder := &checkoutRunAuthorityRecorder{}
			srv := httptest.NewServer(api.New(nil, orchestrator.NewMemoryIdempotency(), nil, api.WithPAM(recorder),
				api.WithPrincipalResolver(func(*http.Request) (authz.Principal, error) { return tc.principal, nil })))
			defer srv.Close()
			id := uuid.NewString()
			for _, call := range []struct {
				path, body string
				success    int
			}{
				{"/api/v1/access/checkouts", `{"target_type":"postgres","target_id":"target","reason":"review","ttl_seconds":60}`, http.StatusAccepted},
				{"/api/v1/access/checkouts/" + id + "/reveal", `{"approval_request_id":"review","intent_digest":"digest"}`, http.StatusOK},
				{"/api/v1/access/checkouts/" + id + "/checkin", `{}`, http.StatusOK},
			} {
				req, err := http.NewRequest(http.MethodPost, srv.URL+call.path, strings.NewReader(call.body))
				if err != nil {
					t.Fatal(err)
				}
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("Idempotency-Key", uuid.NewString())
				resp, err := srv.Client().Do(req)
				if err != nil {
					t.Fatal(err)
				}
				body, _ := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				want := call.success
				if tc.want == http.StatusForbidden {
					want = tc.want
				}
				if resp.StatusCode != want {
					t.Errorf("%s = %d %s, want %d", call.path, resp.StatusCode, body, want)
				}
			}
			if tc.want == http.StatusForbidden && len(recorder.reached) != 0 {
				t.Errorf("bundle run reached checkout service: %v", recorder.reached)
			}
			if tc.want != http.StatusForbidden && strings.Join(recorder.reached, ",") != "request,reveal,checkin" {
				t.Errorf("operator checkout calls = %v", recorder.reached)
			}
		})
	}
}

func TestCheckoutReplaysRequireDirectPrincipal(t *testing.T) {
	const tenant = "11111111-1111-4111-8111-111111111111"
	grant := []authz.Grant{{Role: authz.Role{Name: "checkout", Permissions: []authz.Permission{authz.AccessSessionsOpen}}, Scope: authz.Scope{TenantID: tenant}}}
	var run atomic.Bool
	recorder := &checkoutRunAuthorityRecorder{}
	srv := httptest.NewServer(api.New(nil, orchestrator.NewMemoryIdempotency(), nil, api.WithPAM(recorder),
		api.WithPrincipalResolver(func(*http.Request) (authz.Principal, error) {
			principal := authz.Principal{TenantID: tenant, Subject: "operator", Grants: grant}
			if run.Load() {
				principal.RunID = "22222222-2222-4222-8222-222222222222"
			}
			return principal, nil
		})))
	defer srv.Close()
	id := uuid.NewString()
	for _, call := range []struct {
		path, body string
		success    int
	}{
		{"/api/v1/access/checkouts", `{"target_type":"postgres","target_id":"target","reason":"review","ttl_seconds":60}`, http.StatusAccepted},
		{"/api/v1/access/checkouts/" + id + "/reveal", `{"approval_request_id":"review","intent_digest":"digest"}`, http.StatusOK},
		{"/api/v1/access/checkouts/" + id + "/checkin", `{}`, http.StatusOK},
	} {
		key := uuid.NewString()
		for _, attempt := range []struct {
			isRun bool
			want  int
		}{{false, call.success}, {true, http.StatusForbidden}} {
			run.Store(attempt.isRun)
			req, err := http.NewRequest(http.MethodPost, srv.URL+call.path, strings.NewReader(call.body))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Idempotency-Key", key)
			resp, err := srv.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != attempt.want {
				t.Errorf("%s replay with run=%v = %d %s, want %d", call.path, attempt.isRun, resp.StatusCode, body, attempt.want)
			}
		}
	}
	if strings.Join(recorder.reached, ",") != "request,reveal,checkin" {
		t.Errorf("checkout service calls = %v, want one per direct operation", recorder.reached)
	}
}
