// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"errors"

	"trstctl.com/trstctl/internal/editionseam"
	"trstctl.com/trstctl/internal/policy"
)

// servedLifecyclePolicy hands licensed workers the served policy engine. It
// fails closed until Build has assembled the mutation gate.
type servedLifecyclePolicy struct{ s *Server }

func (p servedLifecyclePolicy) Evaluate(ctx context.Context, in policy.Input) (policy.Decision, error) {
	eng, ok := p.s.protocolGate.Policy.(editionseam.LicensedPolicyEngine)
	if !ok {
		return policy.Decision{}, errors.New("server: lifecycle policy engine is not assembled")
	}
	return eng.Evaluate(ctx, in)
}
