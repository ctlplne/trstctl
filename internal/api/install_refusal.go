// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"errors"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/authz"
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
	// Ended says that nothing more happens by itself, and NextAttempt when it does.
	Ended       bool       `json:"ended"`
	NextAttempt *time.Time `json:"next_attempt_at,omitempty"`
	// Question says that a person can settle it: say that the certificate is theirs.
	Question bool `json:"question,omitempty"`
	// NotSigned says that the host is not the cause: the control plane had no certificate
	// to give it, and Detail says why. UnavailableCA names the CA whose outage that was.
	NotSigned     bool   `json:"not_signed,omitempty"`
	UnavailableCA string `json:"unavailable_ca,omitempty"`
	// DestinationCertificate is what another try has to ask about, as at the enrollment.
	DestinationCertificate *endpointDestinationCertificate `json:"destination_certificate,omitempty"`
}

func installRefusalOf(r store.RefusedInstallation) *identityInstallRefusal {
	out := &identityInstallRefusal{Destination: r.Destination, Renewal: r.Renewal, Detail: r.Said, At: r.At.UTC(),
		Ended: r.Ended, Question: r.Question, NotSigned: r.NotSigned, UnavailableCA: r.UnavailableCA}
	if !r.NextAttempt.IsZero() {
		next := r.NextAttempt.UTC()
		out.NextAttempt = &next
	}
	return out
}

// installRefusals reads the refusals of the listed identities, by identity.
func (a *API) installRefusals(ctx context.Context, tenantID string, ids []string) (map[string]*identityInstallRefusal, error) {
	refused, err := a.store.RefusedInstallations(ctx, tenantID, ids)
	out := make(map[string]*identityInstallRefusal, len(refused))
	for _, r := range refused {
		out[r.IdentityID] = installRefusalOf(r)
	}
	if err == nil {
		err = a.askAboutDestinations(ctx, tenantID, out)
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
	renewal.Blockers = append(renewal.Blockers, strings.TrimSpace(what+refused.Destination+": "+refused.Detail+". "+installNextStep(refused)))
}

// installNextStep says what happens now with a refused installation, and what a person does.
func installNextStep(refused *identityInstallRefusal) string {
	again := "Try again"
	if refused.Renewal {
		again = "Retry renewal"
	}
	switch {
	case refused.NotSigned && refused.Ended:
		return "Once that is repaired, choose " + again + " to try at once."
	case refused.NotSigned:
		// The account of an outage already says when the next attempt is.
		return ""
	case refused.Question:
		return "If your team made that certificate, choose " + again + " and confirm that it is yours."
	case refused.Ended:
		return "Correct that, then choose " + again + "; nothing more happens by itself."
	case refused.NextAttempt != nil:
		return "Repair that on the host; the installation is tried again by itself at " + refused.NextAttempt.Format(time.RFC3339) + "."
	}
	return "Repair that on the host; the installation is tried again by itself now."
}

// askAboutDestinations adds to each ended first installation the certificate that another
// try would ask about.
func (a *API) askAboutDestinations(ctx context.Context, tenantID string, refused map[string]*identityInstallRefusal) error {
	// The question names a host and a file, so only those who may see destinations read it.
	principal, _ := ctx.Value(principalCtxKey).(authz.Principal)
	if !principal.Can(authz.ConnectorsRead, authz.Scope{TenantID: tenantID}) {
		return nil
	}
	for identityID, one := range refused {
		if !one.Ended || one.Renewal {
			continue
		}
		_, certificate, _, err := a.installRetryCertificate(ctx, tenantID, identityID, "")
		if store.IsNotFound(err) || errors.Is(err, errNothingToRetry) {
			continue
		}
		if err != nil {
			return err
		}
		one.DestinationCertificate = certificate
	}
	return nil
}
