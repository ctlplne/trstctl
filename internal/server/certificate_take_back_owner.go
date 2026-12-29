// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"slices"
	"strings"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/store"
)

// nameResponsible gives a certificate that was taken back its owner again, where something
// still says who it was: an identity that manages one of its names, or, when that was lost
// too, the owner that an export recorded on the certificate. Where neither does, or where the
// identities of its names disagree, the certificate stays on the list of what needs work.
func (s *Server) nameResponsible(ctx context.Context, tenantID, recordedOwner string, item *api.CertificateTakeBackItem) error {
	names := make([]string, 0, len(item.SANs))
	for _, name := range item.SANs {
		names = append(names, strings.ToLower(name))
	}
	identities, err := s.store.ManagingIdentities(ctx, tenantID, names)
	if err != nil {
		return err
	}
	owner := recordedOwner
	if len(identities) > 0 {
		first := identities[0]
		if slices.ContainsFunc(identities, func(i store.ManagingIdentity) bool { return i.OwnerID != first.OwnerID }) {
			return nil
		}
		owner, item.IdentityID = first.OwnerID, first.ID
	}
	if owner == "" {
		return nil
	}
	if _, err := s.store.GetOwner(ctx, tenantID, owner); err != nil {
		if store.IsNotFound(err) {
			return nil
		}
		return err
	}
	actor, _ := events.ActorFromContext(ctx)
	if actor.Subject == "" {
		actor.Subject = "take-back"
	}
	if _, err := s.orch.AssignOwnership(ctx, tenantID, owner, []string{"certificate/" + item.CertificateID},
		"restored with the certificate that was taken back", actor.Subject); err != nil {
		return err
	}
	item.OwnerID = owner
	return nil
}
