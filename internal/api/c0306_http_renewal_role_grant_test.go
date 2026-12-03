// SPDX-License-Identifier: BUSL-1.1

package api_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/api"
)

// TestC0306HTTPRenewalRefusedWhileRoleGrantPending proves an agent whose role
// change is pending cannot extend its old roles over HTTP renewal.
func TestC0306HTTPRenewalRefusedWhileRoleGrantPending(t *testing.T) {
	enroller := &enrollOnlyEnroller{}
	a := api.New(nil, nil, nil, api.WithAgentEnroller(enroller))
	pending := true
	api.SetRoleGrantPendingHookForTest(a, func(context.Context, string, string) (bool, error) { return pending, nil })
	body, _ := json.Marshal(map[string]string{"csr": base64.StdEncoding.EncodeToString([]byte("csr-der"))})
	renew := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/enroll/renewal", bytes.NewReader(body))
		req.TLS = agentPeerTLSState(t, time.Hour).ConnectionState()
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		a.AgentRenewalHandler().ServeHTTP(rec, req)
		return rec
	}
	if rec := renew(); rec.Code != http.StatusConflict || len(enroller.renewalPeerChains) != 0 {
		t.Fatalf("renewal with a pending role grant = %d (signed %d), want 409 and no signing: %s", rec.Code, len(enroller.renewalPeerChains), rec.Body.String())
	}
	pending = false
	if rec := renew(); rec.Code != http.StatusOK {
		t.Fatalf("renewal with no pending grant = %d, want 200: %s", rec.Code, rec.Body.String())
	}
}
