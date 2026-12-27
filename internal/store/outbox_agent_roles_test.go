// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"errors"
	"testing"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/store"
)

// The database keeps a closed list of the roles that a job may ask for. A migration that adds
// one writes the whole list again, so each role that any job carries is tried here: one that
// is left out stops the work of that kind of agent.
func TestTheOutboxTakesTheRoleOfEveryKindOfJob(t *testing.T) {
	s := newStore(t)
	if err := s.UpsertTenant(t.Context(), store.Tenant{TenantID: tenantA, Name: "roles"}); err != nil {
		t.Fatal(err)
	}
	queue := func(role string) error {
		kept := errors.New("kept nothing")
		err := s.WithTenant(t.Context(), tenantA, func(tx pgx.Tx) error {
			if _, err := tx.Exec(t.Context(), `INSERT INTO outbox (tenant_id, destination, payload, idempotency_key, required_agent_role)
				VALUES ($1, 'roles.test', '\x7b7d', $2, $3)`, tenantA, "role-"+role, role); err != nil {
				return err
			}
			return kept
		})
		if errors.Is(err, kept) {
			return nil
		}
		return err
	}
	for _, role := range []string{"", "control_plane", mtls.AgentRoleHost, store.LedHostAgentRole, mtls.AgentRoleNetwork, mtls.AgentRoleGateway} {
		if err := queue(role); err != nil {
			t.Errorf("a job for the role %q: %v", role, err)
		}
	}
	if queue("somebody") == nil {
		t.Error("a job for a role that nobody holds was taken")
	}
}
