// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// ChangeIdentityProfile makes profile the one the identity's next issuance and
// every renewal follow, in place of from, the profile the caller reviewed. The
// reason is the audit record of the decision, and approval is the independent
// review of the change where one was asked for; the change uses it up. An
// identity that follows the profile already is left alone.
func (o *Orchestrator) ChangeIdentityProfile(ctx context.Context, tenantID string, identity store.Identity, from, profile, reason string,
	approval *store.OperationApprovalUse) error {
	profile, reason = strings.TrimSpace(profile), strings.TrimSpace(reason)
	if profile == "" || reason == "" {
		return fmt.Errorf("orchestrator: a profile change names a profile and a reason")
	}
	if from == profile {
		return nil
	}
	if _, err := o.ProfileApprovalRequirementByName(ctx, tenantID, profile); err != nil {
		return err
	}
	payload, err := json.Marshal(projections.IdentityProfileChanged{IdentityID: identity.ID, Profile: profile, Previous: from,
		Reason: reason, Approval: approval})
	if err != nil {
		return err
	}
	return o.withTenantCommand(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		locked, _, err := o.store.IdentityApprovalTargetTx(ctx, tx, tenantID, identity.ID, true)
		if err != nil {
			return err
		}
		if State(locked.Status) == StateRevoked || State(locked.Status) == StateRetired {
			return fmt.Errorf("%w: a %s identity has no certificate left to renew, so its profile stays as it is", ErrInvalidTransition, locked.Status)
		}
		current, err := profileNameFromIdentityAttributes(locked.Attributes)
		if err == nil && current == "" {
			current, err = o.readRetainedIdentityProfile(ctx, tenantID, locked.ID, store.ProfileReaderTx{Tx: tx})
		}
		if err != nil {
			return err
		}
		if current != from {
			return fmt.Errorf("%w: the profile of this identity changed meanwhile; review the change again", ErrInvalidTransition)
		}
		if approval != nil {
			if _, err := o.store.ValidateOperationApprovalUseTx(ctx, tx, tenantID, *approval, time.Now().UTC()); err != nil {
				return err
			}
		}
		next := events.Event{Type: projections.EventIdentityProfileChanged, TenantID: tenantID, Data: payload}
		if actor, ok := events.ActorFromContext(ctx); ok {
			next.Actor = &actor
		}
		if approval != nil {
			// The approval records the event that used it. An ID made from the request
			// also lets a retry after a crash find the event it had appended.
			next.ID = uuid.NewSHA1(uuid.NameSpaceOID, []byte("identity-profile-changed\x00"+tenantID+"\x00"+approval.RequestID)).String()
		}
		event, err := o.log.Append(ctx, next)
		if err != nil {
			return err
		}
		if event.Type != next.Type || event.TenantID != tenantID || !bytes.Equal(event.Data, payload) {
			return fmt.Errorf("%w: this approval already belongs to another change", store.ErrIdempotencyConflict)
		}
		return o.proj.ApplyTx(ctx, tx, event)
	})
}
