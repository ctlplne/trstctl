// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// DiscoveryFindingProviderAction is one step of an action taken at the
// provider on what a finding names (A170, A171): revoking an OAuth grant or
// blocking its application. It is kept on the finding itself, under
// metadata.provider_actions.<action>, so the finding shows what was asked of
// the provider and what the provider confirmed.
type DiscoveryFindingProviderAction struct {
	TenantID  string
	FindingID string
	Action    string
	Status    string
	Provider  string
	Detail    string
	RequestID string
	// ProviderRef is the provider's reference for the effect (A174).
	ProviderRef string
	At          time.Time
}

// ApplyDiscoveryFindingProviderActionTx projects one provider action step. A
// step older than the one the finding already shows is left out: a redelivered
// row re-applies its request's recorded result, and that must not replace the
// state of a newer request for the same action.
func (s *Store) ApplyDiscoveryFindingProviderActionTx(ctx context.Context, tx pgx.Tx, a DiscoveryFindingProviderAction) error {
	fields := map[string]any{
		"status": a.Status, "provider": a.Provider, "detail": a.Detail,
		"request_id": a.RequestID, "updated_at": a.At.UTC().Format(time.RFC3339Nano),
	}
	if a.ProviderRef != "" {
		fields["provider_ref"] = a.ProviderRef
	}
	state, err := json.Marshal(fields)
	if err != nil {
		return err
	}
	tag, err := tx.Exec(ctx,
		`UPDATE discovery_findings
		    SET metadata = CASE
		            WHEN (metadata #>> ARRAY['provider_actions', $3::text, 'updated_at'])::timestamptz > $5::timestamptz
		            THEN metadata
		            ELSE jsonb_set(
		                CASE WHEN jsonb_typeof(metadata->'provider_actions') = 'object' THEN metadata
		                     ELSE metadata || '{"provider_actions":{}}'::jsonb END,
		                ARRAY['provider_actions', $3::text], $4::jsonb, true)
		        END
		  WHERE tenant_id = $1 AND id = $2`,
		a.TenantID, a.FindingID, a.Action, state, a.At.UTC())
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("store: provider action names no finding %s", a.FindingID)
	}
	return nil
}
