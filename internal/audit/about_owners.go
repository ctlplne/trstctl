// SPDX-License-Identifier: BUSL-1.1

package audit

import (
	"context"

	"trstctl.com/trstctl/internal/events"
)

// maxAboutOwnerRecords bounds the owner records that one selection follows.
const maxAboutOwnerRecords = 50

// OwnersNamed returns the owner records that the tenant's history gives the things which the
// selection is about. The read model keeps only the current owner of an identity, so the former
// ones are read from the records themselves.
func (s *Service) OwnersNamed(ctx context.Context, tenantID string, about *About) ([]string, error) {
	if tenantID == "" {
		return nil, ErrMissingTenant
	}
	if !about.Found() {
		return nil, nil
	}
	var owners []string
	seen := map[string]bool{}
	err := s.log.WithHistoryRead(ctx, func(readCtx context.Context) error {
		known, err := s.remember(readCtx, tenantID)
		if err != nil {
			return err
		}
		if err := known.visit(readCtx, func(i int) bool { return ownerNamingTypes[known.typeOf(i)] }, func(e events.Event) {
			if e.TenantID != tenantID || !about.mentionedIn(newMentionText(e.Type, e.Data, nil)) {
				return
			}
			if owner := ownerNamed(e.Type, e.Data); owner != "" && !seen[owner] && len(owners) < maxAboutOwnerRecords {
				seen[owner] = true
				owners = append(owners, owner)
			}
		}); err != nil {
			return err
		}
		return known.view.Check(readCtx)
	})
	return owners, err
}
