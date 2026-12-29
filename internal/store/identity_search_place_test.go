// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

// The list names the server under an identity ("Installed on web-1"), so a search for what the list
// shows must find the identity. Each part is matched only for a caller who may read it.
func TestIdentitySearchFindsThePlaceTheListShows(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	const (
		agentID  = "a0000000-0000-4000-8000-000000000a01"
		targetID = "7cf2fa98-746e-48df-a0b7-f1535dbf047b"
		identity = "00000000-0000-4000-8000-0000000000a1"
	)
	if err := s.UpsertAgent(ctx, store.Agent{ID: agentID, TenantID: tenantA, Name: "web-1", Status: "online"}); err != nil {
		t.Fatal(err)
	}
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		return s.ApplyDeploymentTargetUpsertedTx(ctx, tx, store.DeploymentTarget{
			ID: targetID, TenantID: tenantA, Name: "nginx-s05", Type: "nginx",
			Config:  json.RawMessage(`{"required_agent_id":"` + agentID + `","verify_address":"s05.host1.test:443"}`),
			Enabled: true, EnabledSet: true,
		}, "rev-1", time.Now().UTC())
	}); err != nil {
		t.Fatal(err)
	}
	owner, err := s.CreateOwner(ctx, store.Owner{TenantID: tenantA, Kind: store.OwnerTeam, Name: "web-ops"})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertIdentity(ctx, store.Identity{ID: identity, TenantID: tenantA, OwnerID: owner.ID, Kind: store.KindX509Certificate, Name: "s05.host1.test",
		Status: "deployed", Attributes: json.RawMessage(`{"deployment_target_id":"` + targetID + `"}`)}); err != nil {
		t.Fatal(err)
	}
	find := func(query string, places store.IdentityPlaceSearch) int {
		t.Helper()
		rows, err := s.SearchIdentitiesPage(ctx, tenantA, store.ZeroUUID, 10, query, "", places)
		if err != nil {
			t.Fatal(err)
		}
		return len(rows)
	}
	all := store.IdentityPlaceSearch{Destinations: true, Agents: true}
	for _, query := range []string{"web-1", "WEB-1", "nginx-s05", "s05.host1.test:443"} {
		if got := find(query, all); got != 1 {
			t.Errorf("search %q found %d identities, want the one that the list shows with it", query, got)
		}
	}
	if got := find("web-1", store.IdentityPlaceSearch{Destinations: true}); got != 0 {
		t.Errorf("a caller who may not read agents found %d identities by an agent name", got)
	}
	if got := find("nginx-s05", store.IdentityPlaceSearch{}); got != 0 {
		t.Errorf("a caller who may not read destinations found %d identities by a destination name", got)
	}
}
