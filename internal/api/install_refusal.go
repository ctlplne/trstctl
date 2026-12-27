// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"time"

	"trstctl.com/trstctl/internal/store"
)

// identityInstallRefusal is why an identity's certificate is not at its
// destination: the agent there could not install it.
type identityInstallRefusal struct {
	Destination string `json:"destination"`
	// Renewal says that an earlier certificate is installed there and stays.
	Renewal bool      `json:"renewal"`
	Detail  string    `json:"detail"`
	At      time.Time `json:"at"`
}

func installRefusalOf(r store.RefusedInstallation) *identityInstallRefusal {
	return &identityInstallRefusal{Destination: r.Destination, Renewal: r.Renewal, Detail: r.Said, At: r.At.UTC()}
}

// installRefusals reads the refusals of the listed identities, by identity.
func (a *API) installRefusals(ctx context.Context, tenantID string, ids []string) (map[string]*identityInstallRefusal, error) {
	refused, err := a.store.RefusedInstallations(ctx, tenantID, ids)
	out := make(map[string]*identityInstallRefusal, len(refused))
	for _, r := range refused {
		out[r.IdentityID] = installRefusalOf(r)
	}
	return out, err
}

// sayInstallRefused puts the refusal and the next step into the renewal of an
// application view.
func sayInstallRefused(renewal *applicationRenewal, refused *identityInstallRefusal) {
	what := "Not installed yet on "
	if refused.Renewal {
		what = "The renewed certificate is not installed on "
	}
	renewal.NextAction = "delivery retry"
	renewal.Blockers = append(renewal.Blockers, what+refused.Destination+": "+refused.Detail+
		". Repair that on the host; the installation is tried again by itself.")
}
