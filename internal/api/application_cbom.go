// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"net/http"
	"time"

	gouuid "github.com/google/uuid"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/buildinfo"
	"trstctl.com/trstctl/internal/cbom"
	"trstctl.com/trstctl/internal/store"
)

// applicationEvidence is an allowlist. Never serialize the whole identity,
// raw attributes, connector configurations, or a tenant-wide supplement.
type applicationEvidence struct {
	Status      string                        `json:"status"`
	Version     int                           `json:"version"`
	TenantID    string                        `json:"tenant_id"`
	IdentityID  string                        `json:"identity_id"`
	Name        string                        `json:"name"`
	GeneratedAt time.Time                     `json:"generated_at"`
	Owner       *applicationOwner             `json:"owner,omitempty"`
	Issuer      applicationIssuer             `json:"issuer"`
	Profile     *applicationProfile           `json:"profile,omitempty"`
	Current     *cbom.LeafEvidence            `json:"current,omitempty"`
	Predecessor *cbom.LeafEvidence            `json:"predecessor,omitempty"`
	Destination *applicationDestination       `json:"destination,omitempty"`
	Backends    *cbom.ApplicationVerification `json:"backend_verification,omitempty"`
	Approvals   []applicationApproval         `json:"approvals"`
	Unknown     []string                      `json:"unknown"`
}

func (a *API) exportApplicationCBOM(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	version, ok := a.exportSpec(w, r)
	if !ok {
		return
	}
	principal, err := a.principal(r)
	if err != nil {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	ctx := r.Context()
	scope := authz.Scope{TenantID: tenantID}
	allowed := func(p authz.Permission) bool {
		return principal.Can(p, scope) && a.checkABAC(ctx, r, principal, p, scope) == nil
	}
	for _, p := range []authz.Permission{authz.IdentitiesRead, authz.CertsRead, authz.ConnectorsRead} {
		if !allowed(p) {
			a.writeError(w, errStatus(http.StatusForbidden, "Application CBOM export requires identity, certificate, connector and risk read access."))
			return
		}
	}
	id := r.PathValue("id")
	if !validUUIDText(id) {
		a.writeError(w, errStatus(http.StatusBadRequest, "Provide a certificate identity ID."))
		return
	}
	if a.pqcCampaignSigner == nil {
		a.writeError(w, errStatus(http.StatusServiceUnavailable, "CBOM export signing is not configured"))
		return
	}
	view, identity, err := a.identityApplicationCore(ctx, tenantID, id)
	if err != nil {
		a.writeError(w, err)
		return
	}
	if identity.Kind != store.KindX509Certificate && string(identity.Kind) != "x509" {
		a.writeError(w, errStatus(http.StatusBadRequest, "Select an X.509 certificate identity."))
		return
	}
	e := applicationEvidence{
		Status:  identity.Status,
		Version: 1, TenantID: tenantID, IdentityID: identity.ID, Name: identity.Name,
		Issuer: view.Issuer, Destination: view.Destination, Backends: view.BackendVerification,
		Approvals: []applicationApproval{}, Unknown: []string{},
	}
	missing := func(reason string) { e.Unknown = append(e.Unknown, reason) }
	if allowed(authz.OwnersRead) {
		e.Owner = view.Owner
	}
	if e.Owner == nil {
		missing("owner_unavailable")
	}
	if allowed(authz.ProfilesRead) {
		e.Profile = view.Profile
	}
	if e.Profile == nil {
		missing("profile_unavailable")
	}
	if allowed(authz.ApprovalsReview) {
		approvals, cursor, err := a.applicationApprovals(ctx, tenantID, view, identity, nil)
		if err != nil {
			a.writeError(w, err)
			return
		}
		e.Approvals = append(e.Approvals, approvals...)
		if cursor != "" {
			missing("older_approvals_excluded")
		}
	} else {
		missing("approvals_unavailable")
	}
	if e.Destination == nil || e.Destination.LastDeliveryAt == nil {
		missing("delivery_unconfirmed")
	}
	if e.Backends == nil {
		missing("backend_membership_unreviewed")
	} else if e.Backends.State != "verified" && e.Backends.State != "rolled_back" {
		missing("backend_verification_incomplete")
	}
	bill := cbom.NewApplicationBill(tenantID)
	if view.Certificate == nil {
		missing("no_active_certificate")
	} else {
		c, err := a.store.GetCertificate(ctx, tenantID, view.Certificate.ID)
		if err != nil {
			a.writeError(w, err)
			return
		}
		if c.Fingerprint != view.Certificate.Fingerprint || c.Status != "active" {
			a.writeError(w, errStatus(http.StatusConflict, "The active certificate changed. Reload the application before exporting."))
			return
		}
		current, err := bill.AddLeaf(c)
		if err != nil {
			a.writeError(w, err)
			return
		}
		e.Current = &current
		if current.Evidence != "verified_leaf" {
			missing("current_key_unconfirmed")
		}
		if c.ReplacesID != nil {
			before, err := a.store.GetCertificate(ctx, tenantID, *c.ReplacesID)
			switch {
			case err != nil && store.IsNotFound(err):
				missing("predecessor_unavailable")
			case err != nil:
				a.writeError(w, err)
				return
			default:
				previous, err := bill.AddLeaf(before)
				if err != nil {
					a.writeError(w, err)
					return
				}
				e.Predecessor = &previous
				if previous.Evidence != "verified_leaf" {
					missing("previous_key_unconfirmed")
				}
			}
		}
	}
	e.GeneratedAt = time.Now().UTC()
	raw, err := json.Marshal(e)
	if err != nil {
		a.writeError(w, err)
		return
	}
	document, err := bill.Document(cbom.CycloneDXMeta{SpecVersion: version, SerialUUID: gouuid.NewString(), GeneratedAt: e.GeneratedAt, ToolVersion: buildinfo.Version()}, identity.ID, raw)
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.writeSignedCBOM(w, document)
}
