// SPDX-License-Identifier: BUSL-1.1

package api_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// missingCheckouts is a check-out service in which no check-out exists, and
// which rejects every target it is asked about.
type missingCheckouts struct {
	api.PAMService
	asked []string
}

func (m *missingCheckouts) RequestPAMCheckout(context.Context, string, string, api.PAMCheckoutRequest) (api.PAMCheckoutReview, error) {
	m.asked = append(m.asked, "target")
	return api.PAMCheckoutReview{}, store.ErrPAMCheckoutNotFound
}

func (m *missingCheckouts) RevealPAMCheckout(context.Context, string, string, string, api.PAMCheckoutRevealRequest) (*api.PAMCheckoutReveal, error) {
	return nil, store.ErrPAMCheckoutNotFound
}

func (m *missingCheckouts) ListPAMCheckouts(context.Context, string) ([]api.PAMCheckout, error) {
	return nil, nil
}

func (m *missingCheckouts) GetPAMCheckout(context.Context, string, string) (api.PAMCheckout, error) {
	m.asked = append(m.asked, "check-out")
	return api.PAMCheckout{}, store.ErrPAMCheckoutNotFound
}

func (m *missingCheckouts) CheckInPAMCheckout(context.Context, string, string, string) (api.PAMCheckout, error) {
	m.asked = append(m.asked, "check-in")
	return api.PAMCheckout{}, store.ErrPAMCheckoutNotFound
}

// The permission comes before the existence of anything: a caller without the
// right to check out learns nothing about targets, and a caller who may only
// check in their own check-outs learns nothing about whether another exists.
func TestPAMCheckoutPermissionIsCheckedBeforeExistence(t *testing.T) {
	const tenant = "11111111-1111-4111-8111-111111111111"
	holding := func(perms ...authz.Permission) authz.Principal {
		return authz.Principal{TenantID: tenant, Subject: "token", Grants: []authz.Grant{{Role: authz.Role{Name: "r", Permissions: perms}, Scope: authz.Scope{TenantID: tenant}}}}
	}
	call := func(p authz.Principal, path, body string) (int, string, []string) {
		svc := &missingCheckouts{}
		srv := httptest.NewServer(api.New(nil, orchestrator.NewMemoryIdempotency(), nil, api.WithPAM(svc),
			api.WithPrincipalResolver(func(*http.Request) (authz.Principal, error) { return p, nil })))
		defer srv.Close()
		req, err := http.NewRequest(http.MethodPost, srv.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Idempotency-Key", uuid.NewString())
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		raw, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(raw), svc.asked
	}
	request := `{"target_type":"postgres","target_id":"` + uuid.NewString() + `","reason":"review","ttl_seconds":60}`
	status, body, asked := call(holding(authz.AccessRead), "/api/v1/access/checkouts", request)
	if status != http.StatusForbidden || !strings.Contains(body, "access:sessions.open") || strings.Contains(body, "unknown target") || len(asked) != 0 {
		t.Fatalf("check-out without the right = %d %s, asked %v", status, body, asked)
	}
	other := "/api/v1/access/checkouts/" + uuid.NewString() + "/checkin"
	status, body, _ = call(holding(authz.AccessSessionsOpen), other, `{}`)
	if status != http.StatusForbidden || !strings.Contains(body, "your own check-outs") {
		t.Fatalf("check-in of one that does not exist, by a caller of their own = %d %s, want the refusal for one that is not theirs", status, body)
	}
	if status, _, _ = call(holding(authz.AccessWrite), other, `{}`); status != http.StatusNotFound {
		t.Fatalf("check-in by a caller who may check in any = %d, want 404", status)
	}
}
