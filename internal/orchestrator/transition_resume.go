// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// TransitionMadeByKey reports whether the command with this Idempotency-Key already moved
// the identity to state: the event of one of the identity's transitions names the key.
func (o *Orchestrator) TransitionMadeByKey(ctx context.Context, tenantID, identityID string, to State, idempotencyKey string) (bool, error) {
	idempotencyKey = strings.TrimSpace(idempotencyKey)
	if o == nil || o.log == nil || idempotencyKey == "" {
		return false, errors.New("orchestrator: transition lookup needs an event log and an Idempotency-Key")
	}
	history, err := o.store.IdentityTransitions(ctx, tenantID, identityID)
	if err != nil {
		return false, fmt.Errorf("orchestrator: load identity %s history: %w", identityID, err)
	}
	for _, past := range slices.Backward(history) {
		if State(past.ToState) != to {
			continue
		}
		event, found, err := o.log.EventAtSequence(ctx, past.Seq)
		if err != nil {
			return false, fmt.Errorf("orchestrator: load lifecycle event %d: %w", past.Seq, err)
		}
		if !found || event.TenantID != tenantID {
			continue
		}
		var payload transitionPayload
		if err := json.Unmarshal(event.Data, &payload); err != nil {
			return false, fmt.Errorf("orchestrator: decode lifecycle event %d: %w", past.Seq, err)
		}
		if payload.IdentityID == identityID && payload.IdempotencyKey == idempotencyKey {
			return true, nil
		}
	}
	return false, nil
}
