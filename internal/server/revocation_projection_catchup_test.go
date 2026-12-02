// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"net/http"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
)

func TestRevocationCatchUpUsesServedOwnershipProjection(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.OwnershipAttestationCadence = 90 * 24 * time.Hour
	})
	token := seedScopedTokenSubject(t, h.store, h.tenant, "owner-admin@example.test",
		"owners:write", "identities:write", "identities:read", "certs:issue")
	ownerID := servedCreateID(t, h, token, "revocation-owner-create", "/api/v1/owners", map[string]any{
		"kind": "service", "name": "revocation owner", "email": "owner@example.test",
		"application_id": "REVOCATION-APP", "service": "revocation-service",
		"business_unit": "operations", "environment": "production",
	})
	if status, body := secretsReqKey(t, h, http.MethodPost,
		"/api/v1/owners/"+ownerID+"/attest", token, "revocation-owner-attest", nil); status != http.StatusOK {
		t.Fatalf("attest owner = %d: %s", status, body)
	}
	identityID := aud44CreateIssuedIdentity(t, h, token, ownerID, "revocation-catchup")
	if status, body := aud44Transition(t, h, token, identityID, "revocation-deploy", "deployed"); status != http.StatusOK {
		t.Fatalf("deploy identity = %d: %s", status, body)
	}
	if h.srv.revoc == nil {
		t.Fatal("served revocation service is unavailable")
	}
	if err := h.srv.revoc.catchUpNow(t.Context()); err != nil {
		t.Fatalf("revocation catch-up after a deployed identity: %v", err)
	}
}
