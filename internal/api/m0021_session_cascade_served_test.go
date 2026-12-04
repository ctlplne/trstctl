// SPDX-License-Identifier: BUSL-1.1

package api_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// M0021: revoking a machine session also revokes the API token that session
// minted for its own subject, so the token cannot outlive the revoked session.
func TestM0021RevokingMachineSessionRevokesTokenItMinted(t *testing.T) {
	if testing.Short() {
		t.Skip("served machine-session cascade needs embedded postgres")
	}
	h := newMachineSessionHarnessWithScopes(t, []string{"access:write", "secrets:read"})
	status, login := h.login(t, "cascade-workload")
	if status != http.StatusOK {
		t.Fatalf("machine login status=%d", status)
	}
	sessionID, _ := login["session_id"].(string)
	bearer, _ := login["token"].(string)
	body := `{"subject":"cascade-workload","scopes":["secrets:read"]}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/access/api-tokens", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+bearer)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Idempotency-Key", "m0021-cascade-mint-1")
	rec := httptest.NewRecorder()
	h.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("mint with the session bearer = %d: %s", rec.Code, rec.Body.String())
	}
	var minted struct {
		ID    string `json:"id"`
		Token string `json:"token"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &minted); err != nil || minted.ID == "" || minted.Token == "" {
		t.Fatalf("mint response %q: %v", rec.Body.String(), err)
	}
	if status, body := h.doBearer(t, http.MethodGet, "/api/v1/secrets/auth-methods", minted.Token); status != http.StatusOK {
		t.Fatalf("minted token before revoke = %d: %s", status, body)
	}
	if rec, err := h.store.GetAPIToken(t.Context(), msTenantA, minted.ID); err != nil || rec.MintedVia != sessionID {
		t.Fatalf("minted token records minting credential %q (err %v), want session %s", rec.MintedVia, err, sessionID)
	}
	if status, body := h.do(t, http.MethodPost, "/api/v1/secrets/sessions/"+sessionID+"/revoke", msTenantA, "m0021-cascade-revoke-1", nil); status != http.StatusOK {
		t.Fatalf("revoke session = %d: %s", status, body)
	}
	if status, body := h.doBearer(t, http.MethodGet, "/api/v1/secrets/auth-methods", minted.Token); status != http.StatusUnauthorized {
		t.Fatalf("token minted from the revoked session = %d, want 401: %s", status, body)
	}
}
