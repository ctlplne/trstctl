// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"strings"

	"trstctl.com/trstctl/internal/issuancerequest"
	"trstctl.com/trstctl/internal/store"
)

type requesterRemovedKey struct{}

func requesterRemoved(ctx context.Context) bool {
	removed, _ := ctx.Value(requesterRemovedKey{}).(bool)
	return removed
}

// CloseIssuanceRequestsOfMember cancels the certificate requests that a person
// who is taken off still has open: nobody is left to ask for them, and an
// approval of one would hand them a certificate. It answers with the requests
// as they were, so that whoever took the person off can ask again for what is
// still needed.
func (o *Orchestrator) CloseIssuanceRequestsOfMember(ctx context.Context, tenantID, subject, actor, reason string) ([]store.IssuanceRequest, error) {
	open, err := o.store.OpenIssuanceRequestsOf(ctx, tenantID, subject)
	if err != nil {
		return nil, err
	}
	why := "the requester was taken off this organization"
	if reason = strings.TrimSpace(reason); reason != "" {
		why += ": " + reason
	}
	ctx = context.WithValue(ctx, requesterRemovedKey{}, true)
	for _, request := range open {
		if _, err := o.DecideIssuanceRequest(ctx, tenantID, request.ID, issuancerequest.StateCancelled, actor, why, ""); err != nil {
			return nil, err
		}
	}
	return open, nil
}
