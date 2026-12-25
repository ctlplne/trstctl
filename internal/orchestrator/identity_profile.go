// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// ChangeIdentityProfile makes profile the one the identity's next issuance and
// every renewal follow. The reason is the audit record of the decision. An
// identity that follows the profile already is left alone.
func (o *Orchestrator) ChangeIdentityProfile(ctx context.Context, tenantID string, identity store.Identity, profile, reason string) error {
	profile, reason = strings.TrimSpace(profile), strings.TrimSpace(reason)
	if profile == "" || reason == "" {
		return fmt.Errorf("orchestrator: a profile change names a profile and a reason")
	}
	if State(identity.Status) == StateRevoked || State(identity.Status) == StateRetired {
		return fmt.Errorf("%w: a %s identity has no certificate left to renew, so its profile stays as it is", ErrInvalidTransition, identity.Status)
	}
	current, err := o.IdentityProfileName(ctx, tenantID, identity)
	if err != nil {
		return err
	}
	if current == profile {
		return nil
	}
	if _, err := o.ProfileApprovalRequirementByName(ctx, tenantID, profile); err != nil {
		return err
	}
	payload, err := json.Marshal(projections.IdentityProfileChanged{IdentityID: identity.ID, Profile: profile, Previous: current, Reason: reason})
	if err != nil {
		return err
	}
	_, err = o.emit(ctx, projections.EventIdentityProfileChanged, tenantID, payload)
	return err
}
