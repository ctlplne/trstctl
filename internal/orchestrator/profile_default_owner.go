// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"encoding/json"

	"trstctl.com/trstctl/internal/profile"
)

// IdentityProfileDefaultOwner is the team that the profile named in an identity's attributes
// names as owner of what it issues, for a request that names no owner. It is empty when the
// attributes name no profile or the profile names no team; the request then fails as before.
func (o *Orchestrator) IdentityProfileDefaultOwner(ctx context.Context, tenantID string, attrs json.RawMessage) string {
	name, err := profileNameFromIdentityAttributes(attrs)
	if err != nil || name == "" {
		return ""
	}
	rec, err := o.store.GetActiveProfile(ctx, tenantID, name)
	if err != nil {
		return ""
	}
	var spec profile.CertificateProfile
	if json.Unmarshal(rec.Spec, &spec) != nil {
		return ""
	}
	return spec.DefaultOwnerID
}
