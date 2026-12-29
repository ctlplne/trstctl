// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/ca"
	"trstctl.com/trstctl/internal/config"
	cryptoca "trstctl.com/trstctl/internal/crypto/ca"
	"trstctl.com/trstctl/internal/orchestrator"
)

// keepingCA never revokes.
type keepingCA struct{ *ownLifetimeCA }

func (keepingCA) Revoke(context.Context, ca.RevokeRequest) error {
	return errors.New("this account has no right to revoke")
}

// A CA sends a certificate that breaks the rule and then does not revoke it. When trstctl gives
// up, the page says so and what to do, and the next good certificate does not delete the record
// of the one that is still valid.
func TestServedGivenUpRevocationIsKeptAndSaid(t *testing.T) {
	issuer, err := cryptoca.NewAuthority("Keeping CA")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(issuer.Destroy)
	upstream := keepingCA{&ownLifetimeCA{issuer: issuer, lifetime: 24 * time.Hour}}
	h := newServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.ExternalCAs = []ExternalCA{{ID: "keeping", Type: "smallstep", TenantID: servedTestTenant, CA: upstream}}
	})
	registerServedTenant(t, h, "revocation given up")
	token := seedScopedToken(t, h.store, h.tenant, "profiles:write", "owners:write", "identities:write", "identities:read", "connectors:write", "certs:issue", "certs:read", "issuers:read")
	create := func(path string, body any) string {
		t.Helper()
		code, out := secretsReq(t, h, http.MethodPost, path, token, body)
		if code != http.StatusCreated {
			t.Fatalf("create %s: %d %s", path, code, out)
		}
		var v struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(out, &v); err != nil {
			t.Fatal(err)
		}
		return v.ID
	}
	create("/api/v1/profiles", map[string]any{"name": "short", "spec": map[string]any{"max_validity": "30m", "allowed_protocols": []string{"api"}}})
	owner := create("/api/v1/owners", map[string]any{"kind": "workload", "name": "Short lived"})
	id := create("/api/v1/identities", map[string]any{"kind": "x509_certificate", "name": "short.kept.example.test", "owner_id": owner,
		"attributes": map[string]any{"profile_name": "short", "issuing_authority_source": "external", "issuing_authority_id": "keeping"}})
	code, out := secretsReq(t, h, http.MethodPost, "/api/v1/identities/"+id+"/transitions", token, map[string]any{"to": "issued", "reason": "first certificate"})
	if code != http.StatusOK && code != http.StatusAccepted {
		t.Fatalf("issue: %d %s", code, out)
	}
	drainServedOutbox(t, h)
	note, found, err := h.store.ExternalCAIdentityNote(t.Context(), h.tenant, id)
	if err != nil || !found {
		t.Fatalf("no note of the refused certificate: %v %v", found, err)
	}
	// The command has one attempt left.
	if _, err := h.store.SystemPool().Exec(t.Context(), `UPDATE outbox SET attempts = 9, next_attempt_at = now()
		WHERE tenant_id = $1 AND destination = $2 AND status = 'pending'`, h.tenant, orchestrator.DestinationExternalCARevokeRefused); err != nil {
		t.Fatal(err)
	}
	drainServedOutbox(t, h)

	given := "revoke serial " + note.Serial + " at the CA"
	read := func() string {
		t.Helper()
		code, out := secretsReq(t, h, http.MethodGet, "/api/v1/home/attention", token, nil)
		if code != http.StatusOK {
			t.Fatalf("home: %d %s", code, out)
		}
		return string(out)
	}
	if home := read(); !strings.Contains(home, given) || strings.Contains(home, "trstctl is revoking") {
		t.Fatalf("after the last try Home says %s, want it to say %q", home, given)
	}

	// The next certificate keeps the rule.
	upstream.mu.Lock()
	upstream.lifetime = 15 * time.Minute
	upstream.mu.Unlock()
	if err := h.srv.orch.RecordExternalCAOrdersCleared(t.Context(), h.tenant, id, "a good certificate"); err != nil {
		t.Fatal(err)
	}
	if home := read(); !strings.Contains(home, given) {
		t.Fatalf("the record of a certificate that is still valid was deleted: %s", home)
	}
}
