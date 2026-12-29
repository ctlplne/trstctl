// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/heldkey"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// endpointDestinationCertificate is what the host's scan saw in the files that the
// destination is going to write, where only a person can say that it is theirs.
type endpointDestinationCertificate struct {
	Host              string   `json:"host"`
	Path              string   `json:"path"`
	CertificateSHA256 string   `json:"certificate_sha256"`
	Names             []string `json:"names,omitempty"`
	Issuer            string   `json:"issuer,omitempty"`
	SelfSigned        bool     `json:"self_signed"`
	AuthorityKnown    bool     `json:"authority_known"`
	HostCanProveKey   bool     `json:"host_can_prove_key"`
	Question          string   `json:"question"`
	Confirmed         bool     `json:"confirmed"`
}

// reviewDestinationCertificate returns the certificate that a person has to speak for before
// this binding can issue, or nil when no word is needed. confirmed is the SHA-256 that the
// request answers with; an earlier answer about the same destination counts too.
func (a *API) reviewDestinationCertificate(ctx context.Context, tenantID, agentID, name, confirmed string,
	target endpointBindingTargetSummary) (*endpointDestinationCertificate, error) {
	if agentID == "" {
		return nil, nil
	}
	seen, err := heldkey.Look(ctx, a.store, tenantID, a.platformCADER(),
		store.DeploymentTarget{ID: target.ID, Type: target.Connector, Config: target.Config}, agentID, []string{name})
	if err != nil || !seen.NeedsWord() {
		return nil, err
	}
	out := &endpointDestinationCertificate{Host: seen.Host, Path: seen.Path, CertificateSHA256: seen.CertificateSHA256,
		Names: seen.Names, Issuer: seen.Issuer, SelfSigned: seen.SelfSigned, AuthorityKnown: seen.VouchedBy != "",
		HostCanProveKey: seen.Unprovable == "", Question: destinationQuestion(seen),
		Confirmed: sameFingerprint(confirmed, seen.CertificateSHA256)}
	if !out.Confirmed && target.ID != "" {
		answer, err := a.store.TargetCertificateAnswer(ctx, tenantID, target.ID)
		if err != nil {
			return nil, err
		}
		out.Confirmed = sameFingerprint(answer.CertificateSHA256, seen.CertificateSHA256) && (out.HostCanProveKey || answer.WordOnly)
	}
	return out, nil
}

// validateReviewedDestinationCertificate refuses a binding whose destination reports
// another certificate than the one the person answered about.
func (a *API) validateReviewedDestinationCertificate(ctx context.Context, tenantID string, req endpointBindingRequest, reviewed endpointBindingPreviewResponse) error {
	agentID, err := a.store.ValidateHostTargetAssignment(ctx, tenantID, reviewed.Target.Connector, reviewed.Target.Config)
	if err != nil {
		return errWithStatus(http.StatusConflict, err)
	}
	now, err := a.reviewDestinationCertificate(ctx, tenantID, agentID, req.IdentityName, req.ConfirmedCertificate, reviewed.Target)
	if err != nil {
		return err
	}
	return now.unanswered()
}

// recordDestinationAnswer writes the answer of this request into the history, on the
// destination it was given about.
func (a *API) recordDestinationAnswer(ctx context.Context, tenantID, requestKey string, req endpointBindingRequest,
	targetID string, certificate *endpointDestinationCertificate) error {
	if certificate == nil || !sameFingerprint(req.ConfirmedCertificate, certificate.CertificateSHA256) {
		return nil
	}
	return a.orch.ConfirmDestinationCertificate(ctx, tenantID, requestKey, projections.DestinationCertificateConfirmed{
		TargetID: targetID, CertificateSHA256: certificate.CertificateSHA256, Path: certificate.Path,
		WordOnly: !certificate.HostCanProveKey})
}

// errNothingToRetry says that the identity has no failed first installation on a
// destination that asks anything.
var errNothingToRetry = errors.New("no installation to try again")

// installRetryCertificate reads what another try of a failed first installation has to ask
// about, with the destination it concerns.
func (a *API) installRetryCertificate(ctx context.Context, tenantID, identityID, confirmed string) (store.Identity, *endpointDestinationCertificate, string, error) {
	var identity store.Identity
	if _, failed, err := a.store.FailedHostInstall(ctx, tenantID, identityID); err != nil || !failed {
		return identity, nil, "", errors.Join(err, errNothingToRetry)
	}
	identity, err := a.store.GetIdentity(ctx, tenantID, identityID)
	if err != nil {
		return identity, nil, "", err
	}
	targetID := identityDeploymentTargetID(identity)
	if targetID == "" {
		return identity, nil, "", errNothingToRetry
	}
	target, err := a.store.GetDeploymentTarget(ctx, tenantID, targetID)
	if err != nil {
		return identity, nil, "", err
	}
	agentID, err := a.store.ValidateHostTargetAssignment(ctx, tenantID, target.Type, target.Config)
	if err != nil {
		// The destination cannot be installed to at all, so there is nothing to ask.
		return identity, nil, "", errNothingToRetry
	}
	certificate, err := a.reviewDestinationCertificate(ctx, tenantID, agentID, identity.Name, confirmed,
		endpointBindingTargetSummary{ID: target.ID, Name: target.Name, Connector: target.Type, Config: target.Config})
	return identity, certificate, targetID, err
}

// answerBeforeInstallRetry asks the question of the enrollment again before a failed first
// installation is queued once more: the destination may report another certificate by now.
func (a *API) answerBeforeInstallRetry(ctx context.Context, tenantID, identityID, requestKey, confirmed string) error {
	if a.store == nil {
		return nil
	}
	_, certificate, targetID, err := a.installRetryCertificate(ctx, tenantID, identityID, confirmed)
	if errors.Is(err, errNothingToRetry) || err == nil && certificate == nil {
		return nil
	}
	if err != nil {
		return err
	}
	if !certificate.Confirmed {
		return unansweredDestination(certificate)
	}
	// An answer starts a certificate, so it takes what enrolling takes.
	if sameFingerprint(confirmed, certificate.CertificateSHA256) {
		principal, _ := ctx.Value(principalCtxKey).(authz.Principal)
		if !principal.Can(authz.ConnectorsWrite, authz.Scope{TenantID: tenantID}) {
			return errStatus(http.StatusForbidden, "only somebody who may enroll this destination can say that this certificate is yours")
		}
	}
	return a.recordDestinationAnswer(ctx, tenantID, requestKey,
		endpointBindingRequest{ConfirmedCertificate: confirmed}, targetID, certificate)
}

func sameFingerprint(a, b string) bool {
	normal := func(v string) string {
		return strings.ReplaceAll(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(v)), "sha256:"), ":", "")
	}
	return normal(a) != "" && normal(a) == normal(b)
}

// destinationQuestion says what the scan saw and asks the one thing only a person knows.
func destinationQuestion(seen *heldkey.Sighting) string {
	issuer := "it says that " + seen.Issuer + " issued it, and no authority that you know signed it"
	switch {
	case seen.SelfSigned:
		issuer = "it signed itself"
	case seen.VouchedBy != "":
		issuer = seen.Issuer + " issued it"
	}
	q := seen.Host + " already has a certificate in " + seen.Path
	if len(seen.Names) > 0 {
		q += " for " + strings.Join(seen.Names, ", ")
	}
	q += "; " + issuer + "."
	if seen.Unprovable != "" {
		q += " The host cannot prove that it holds its key, because " + seen.Unprovable + "."
	}
	return q + " Is this certificate yours, for example a placeholder that your team made?"
}

// destinationCertificateFact is the answer as an approver reads it among the changes.
func destinationCertificateFact(c *endpointDestinationCertificate) string {
	proof := "The host still has to prove that it holds the key of exactly this certificate."
	if !c.HostCanProveKey {
		proof = "The host cannot prove that it holds the key, so this word stands alone."
	}
	return "Confirmed as yours: the certificate already in " + c.Path + " on " + c.Host +
		" (SHA-256 " + c.CertificateSHA256 + "). " + proof
}

// unanswered refuses as long as the destination has a certificate that nobody has spoken for.
// A preview can be unready for another reason, which has its own refusal.
func (c *endpointDestinationCertificate) unanswered() error {
	if c == nil || c.Confirmed {
		return nil
	}
	return unansweredDestination(c)
}

// unansweredDestination is the refusal of a binding whose question nobody answered.
func unansweredDestination(c *endpointDestinationCertificate) error {
	return errStatus(http.StatusConflict, c.Question+" If it is, say so when you review the request (from the command line or the API, send "+
		"confirmed_certificate_sha256 "+c.CertificateSHA256+"). If nobody on your team made it, treat this as an incident. Nothing was queued or changed")
}
