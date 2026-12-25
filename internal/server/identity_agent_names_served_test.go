// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/sshtrustrollout"
	"trstctl.com/trstctl/internal/store"
)

// A caller learns the name of an agent only with agents:read, and the name of an identity only
// with identities:read, whichever list it asks.
func TestServedAgentAndIdentityNamesFollowTheRightToReadEach(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	ctx := t.Context()
	const identityID = "33333333-3333-4333-8333-33333333d001"
	const siteName = "held-site.example.test"
	agent := store.Agent{TenantID: h.tenant, ID: sshtrustrollout.EnrolledAgentID(h.tenant, "names-agent"), Name: "names-agent", Status: "active", Version: "1.0.0"}
	if err := h.store.UpsertAgent(ctx, agent); err != nil {
		t.Fatal(err)
	}
	owner, err := h.store.CreateOwner(ctx, store.Owner{TenantID: h.tenant, Kind: store.OwnerTeam, Name: "names ops"})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.store.UpsertIdentity(ctx, store.Identity{ID: identityID, TenantID: h.tenant, Kind: store.KindX509Certificate, Name: siteName,
		OwnerID: owner.ID, Status: "deployed", Attributes: json.RawMessage(`{}`)}); err != nil {
		t.Fatal(err)
	}
	if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO outbox (tenant_id, destination, payload, idempotency_key, required_agent_id, claimed_by_agent_id, claim_expires_at, claim_attempts)
			VALUES ($1, 'endpoint.renew', $2, 'renew:names', $3, $3, $4, 1)`,
			h.tenant, []byte(`{"identity_id":"`+identityID+`"}`), agent.ID, time.Now().Add(10*time.Minute))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	agentsOnly := seedScopedToken(t, h.store, h.tenant, "agents:read")
	both := seedScopedToken(t, h.store, h.tenant, "agents:read", "identities:read")
	identitiesOnly := seedScopedToken(t, h.store, h.tenant, "identities:read")

	heldJob := func(token string) (identity string, hidden bool) {
		t.Helper()
		status, body := secretsReq(t, h, http.MethodGet, "/api/v1/agents", token, nil)
		var list struct {
			Agents []struct {
				ID       string `json:"id"`
				HeldJobs []struct {
					Identity       string `json:"identity"`
					IdentityHidden bool   `json:"identity_hidden"`
				} `json:"held_jobs"`
			} `json:"agents"`
		}
		if status != http.StatusOK || json.Unmarshal(body, &list) != nil {
			t.Fatalf("list agents: %d %s", status, body)
		}
		for _, a := range list.Agents {
			if a.ID == agent.ID && len(a.HeldJobs) == 1 {
				return a.HeldJobs[0].Identity, a.HeldJobs[0].IdentityHidden
			}
		}
		t.Fatalf("the held job is missing: %s", body)
		return "", false
	}
	if name, hidden := heldJob(agentsOnly); name != "" || !hidden {
		t.Errorf("without identities:read the held job names %q (hidden = %v), want no name and a note that it is hidden", name, hidden)
	}
	if name, hidden := heldJob(both); name != siteName || hidden {
		t.Errorf("with identities:read the held job names %q (hidden = %v), want %q", name, hidden, siteName)
	}

	path := "/api/v1/identities?agent=" + agent.Name
	if status, body := secretsReq(t, h, http.MethodGet, path, identitiesOnly, nil); status != http.StatusForbidden {
		t.Errorf("identities of an agent without agents:read: HTTP %d %s, want 403", status, body)
	}
	if status, body := secretsReq(t, h, http.MethodGet, path, both, nil); status != http.StatusOK {
		t.Errorf("identities of an agent with both rights: HTTP %d %s, want 200", status, body)
	}
}
