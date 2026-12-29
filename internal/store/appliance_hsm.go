// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"time"
)

// Keys made in an appliance's HSM. Core knows only that a destination says so.
// Whether such a renewal may go ahead is answered by what is attached here;
// without it, none does.

// ApplianceHSMGate answers why a renewal at a destination with keys in an HSM
// is held, or a zero block when it may go ahead.
type ApplianceHSMGate func(ctx context.Context, tenantID string, target DeploymentTarget) (RenewalBlock, error)

// BlockApplianceHSM holds a renewal at a destination whose keys are made in an
// HSM, when that is not available.
const BlockApplianceHSM = "appliance_hsm_unavailable"

// SetApplianceHSMGate attaches the answer. Nil takes it away.
func (s *Store) SetApplianceHSMGate(gate ApplianceHSMGate) {
	if gate == nil {
		s.applianceHSMGate.Store(nil)
		return
	}
	s.applianceHSMGate.Store(&gate)
}

func (s *Store) applianceHSMBlock(ctx context.Context, tenantID string, target DeploymentTarget) (RenewalBlock, error) {
	gate := s.applianceHSMGate.Load()
	if gate == nil {
		at := time.Now().UTC().Format("2 January 2006")
		return RenewalBlock{BlockApplianceHSM, "the destination " + target.Name + " makes its keys in the device's HSM, which needs the Enterprise " +
			"license feature \"Keys in an appliance's HSM\" (checked " + at + "). Nothing was changed; the certificate in service keeps working"}, nil
	}
	return (*gate)(ctx, tenantID, target)
}
