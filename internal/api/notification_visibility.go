// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/privacyref"
	"trstctl.com/trstctl/internal/store"
)

// otherPersonsDeliveryFailure reports whether the row is a failed mail to one named person
// that somebody else asks to see. A person who only answers for certificates cannot read the
// owner directory either, so the failed mail of a colleague is no concern of theirs: it
// names whom trstctl tried to reach. Those who read the directory see every row.
func otherPersonsDeliveryFailure(ctx context.Context, row store.NotificationOutboxRecord) bool {
	// A notice about a case would tell anybody else that there is one, its
	// delivery state too, so only the person it is addressed to sees it.
	if row.Destination == notify.DestinationPAMCase {
		p, ok := ctx.Value(principalCtxKey).(authz.Principal)
		return !ok || p.Subject == "" || row.ResponderRef != privacyref.SubjectRef(row.TenantID, p.Subject)
	}
	if row.Status != "dead" || (row.Destination != notify.DestinationExpiryOwner && row.Destination != notify.DestinationOwnership) {
		return false
	}
	if applicationSectionAllowed(ctx, row.TenantID, authz.OwnersRead) {
		return false
	}
	p, ok := ctx.Value(principalCtxKey).(authz.Principal)
	return !ok || p.Subject == "" || row.ResponderRef == "" || row.ResponderRef != privacyref.SubjectRef(row.TenantID, p.Subject)
}
