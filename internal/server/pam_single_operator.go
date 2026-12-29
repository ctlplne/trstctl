// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"fmt"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/authz"
)

// Texts of the refusals a single-operator mark meets in privileged access.
// They match the shared approval engine's wording.
const (
	pamSoleOperatorUnavailableText = "single-operator approval is not available: the tenant has not turned single-operator mode on, or someone else can decide privileged access and must approve"
	pamSoleOperatorRegulatedText   = "single-operator approval is not available under regulated governance"
)

// pamSoleOperatorHolds reports whether subject may act alone right now: the
// deployment is not regulated and the tenant's single-operator standing holds
// for subject. It is the only test the privileged-access gates use.
func (s *pamService) pamSoleOperatorHolds(ctx context.Context, tenantID, subject string) (bool, error) {
	if s.regulatedGovernance {
		return false, nil
	}
	return s.store.SingleOperatorStanding(ctx, tenantID, subject, authz.ApprovalPrivilegedAccess)
}

// requirePAMSoleOperator refuses a single-operator mark unless subject may
// act alone now (regulated governance first, then the live standing).
func (s *pamService) requirePAMSoleOperator(ctx context.Context, tenantID, subject string) error {
	if s.regulatedGovernance {
		return fmt.Errorf("%w: %s", api.ErrPAMRejected, pamSoleOperatorRegulatedText)
	}
	standing, err := s.store.SingleOperatorStanding(ctx, tenantID, subject, authz.ApprovalPrivilegedAccess)
	if err != nil {
		return err
	}
	if standing {
		return nil
	}
	d, err := s.store.DiagnoseSingleOperator(ctx, tenantID, subject, authz.ApprovalPrivilegedAccess)
	if err != nil {
		return fmt.Errorf("%w: %s", api.ErrPAMRejected, pamSoleOperatorUnavailableText)
	}
	return fmt.Errorf("%w: %s", api.ErrPAMRejected, api.SoleOperatorUnavailableText(d, subject, authz.ApprovalPrivilegedAccess))
}

// pamSoleSelfApplies reports whether a rule or standing approval its author
// marked single_operator may approve the author's own request: the author is
// the requester (a bundle run counts as its principal) and the tenant's
// single-operator standing holds for them right now. It is checked each time
// the rule or approval would apply, since both are standing grants.
func (s *pamService) pamSoleSelfApplies(ctx context.Context, tenantID, author, requester string, marked bool) (bool, error) {
	if !marked || !authz.SameApprovalPrincipal(author, requester) {
		return false, nil
	}
	return s.pamSoleOperatorHolds(ctx, tenantID, author)
}
