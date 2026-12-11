// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/switchkit"
)

// switchingExportCertificate contains only portable facts. Database IDs and
// coverage notes belong in the companion records, outside the import columns.
type switchingExportCertificate struct {
	Fingerprint      string     `json:"fingerprint_sha256"`
	Status           string     `json:"certificate_status"`
	InventoryOnly    bool       `json:"inventory_only,omitempty"`
	PEM              string     `json:"certificate_pem,omitempty"`
	CommonName       string     `json:"common_name,omitempty"`
	SANs             []string   `json:"sans,omitempty"`
	Serial           string     `json:"serial,omitempty"`
	Issuer           string     `json:"issuer,omitempty"`
	NotAfter         *time.Time `json:"not_after,omitempty"`
	KeyAlgorithm     string     `json:"key_algorithm,omitempty"`
	OwnerEmail       string     `json:"owner_email,omitempty"`
	OwnerName        string     `json:"owner_name,omitempty"`
	Application      string     `json:"application,omitempty"`
	Policy           string     `json:"source_policy,omitempty"`
	CAAccount        string     `json:"source_ca_account,omitempty"`
	Endpoints        []string   `json:"endpoints,omitempty"`
	Target           string     `json:"source_deployment_target,omitempty"`
	ApprovalRequired *bool      `json:"cutover_approval_required,omitempty"`
}
type switchingExportRecord struct {
	ID           string `json:"certificate_id"`
	Fingerprint  string `json:"fingerprint_sha256"`
	Subject      string `json:"subject"`
	Location     string `json:"deployment_location,omitempty"`
	RenewalRoute string `json:"renewal_route"`
}
type switchingExport struct {
	Format       string                       `json:"format"`
	Certificates []switchingExportCertificate `json:"certificates"`
	Records      []switchingExportRecord      `json:"records"`
}

func (a *API) exportSelectedCertificates(w http.ResponseWriter, r *http.Request) {
	tenant, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	if err := a.checkReviewedAccount(r); err != nil {
		a.writeError(w, err)
		return
	}
	values := r.URL.Query()["certificate_ids"]
	if len(values) != 1 || len(values[0]) > 3700 {
		a.writeError(w, errStatus(http.StatusBadRequest, "select between 1 and 100 distinct certificate IDs"))
		return
	}
	ids := strings.Split(values[0], ",")
	if len(ids) > 100 {
		a.writeError(w, errStatus(http.StatusBadRequest, "select at most 100 certificates per export"))
		return
	}
	seen := make(map[string]bool, len(ids))
	for i, raw := range ids {
		id := strings.ToLower(raw)
		if len(id) != 36 || !validUUIDText(id) || seen[id] {
			a.writeError(w, errStatus(http.StatusBadRequest, "each selected certificate must have one distinct UUID"))
			return
		}
		ids[i] = id
		seen[id] = true
	}
	result, err := a.selectedCertificateExport(r.Context(), tenant, ids)
	if err != nil {
		a.writeError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Disposition", `attachment; filename="trstctl-certificate-inventory.json"`)
	a.writeJSON(w, http.StatusOK, result)
}

func (a *API) selectedCertificateExport(ctx context.Context, tenant string, ids []string) (switchingExport, error) {
	out := switchingExport{Format: switchkit.Format}
	bindings := map[string][]string{}
	if applicationSectionAllowed(ctx, tenant, authz.IdentitiesRead) {
		var err error
		bindings, err = a.store.CertificateIdentityBindings(ctx, tenant, ids)
		if err != nil {
			return out, err
		}
	}
	fingerprints := make([]string, 0, len(ids))
	// Reserve the envelope and the pending-status label before allocating any
	// more rows. The completed file must fit the ordinary importer's byte limit.
	size := 128
	for _, id := range ids {
		cert, err := a.store.GetCertificate(ctx, tenant, id)
		if err != nil {
			return out, err
		}
		row, meta, err := a.portableCertificate(ctx, tenant, cert, bindings[id])
		if err != nil {
			return out, err
		}
		sample, err := json.Marshal([]any{row, meta})
		if err != nil {
			return out, err
		}
		size += len(sample) + 32
		if size > switchkit.MaxBytes {
			return out, errStatus(http.StatusUnprocessableEntity, "select fewer certificates so this file fits the 20 MiB import limit")
		}
		fingerprints = append(fingerprints, row.Fingerprint)
		out.Certificates = append(out.Certificates, row)
		out.Records = append(out.Records, meta)
	}
	pending, err := a.store.PendingCertificateRevocationFingerprints(ctx, tenant, fingerprints)
	if err != nil {
		return out, err
	}
	for i, row := range out.Certificates {
		if row.Status == "active" && pending[row.Fingerprint] {
			out.Certificates[i].Status = "revocation_pending"
		}
	}
	return out, nil
}

func (a *API) portableCertificate(ctx context.Context, tenant string, c store.Certificate, identities []string) (switchingExportCertificate, switchingExportRecord, error) {
	row := switchingExportCertificate{InventoryOnly: true, Fingerprint: c.Fingerprint, Status: c.Status, SANs: c.SANs, Serial: c.Serial, Issuer: c.Issuer, NotAfter: c.NotAfter, KeyAlgorithm: c.KeyAlgorithm}
	meta := switchingExportRecord{ID: c.ID, Fingerprint: c.Fingerprint, Subject: c.Subject, Location: c.DeploymentLocation, RenewalRoute: "no_exact_identity"}
	if len(c.CertificateDER) > 0 {
		// The retained column holds one binary leaf. A tolerant PEM reader
		// could identify the first certificate without validating all bytes.
		if len(c.CertificateDER) > switchkit.MaxBytes {
			return row, meta, errStatus(http.StatusUnprocessableEntity, "the retained certificate is larger than the portable export limit")
		}
		info, err := certinfo.InspectDER(c.CertificateDER)
		if err != nil || info.SHA256Fingerprint != c.Fingerprint {
			return row, meta, errStatus(http.StatusConflict, "the retained public leaf does not match its inventory fingerprint")
		}
		row.PEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.CertificateDER}))
		row.CommonName = info.CommonName
	} else if !strings.ContainsAny(c.Subject, "=,") {
		row.CommonName = c.Subject
	}
	if c.OwnerID != nil && applicationSectionAllowed(ctx, tenant, authz.OwnersRead) {
		owner, err := a.store.GetOwner(ctx, tenant, *c.OwnerID)
		if err != nil {
			return row, meta, err
		}
		row.OwnerEmail, row.OwnerName, row.Application = owner.Email, owner.Name, owner.ApplicationID
	}
	if !applicationSectionAllowed(ctx, tenant, authz.IdentitiesRead) {
		meta.RenewalRoute = "identity_access_required"
		return row, meta, nil
	}
	if len(identities) != 1 {
		if len(identities) > 1 {
			meta.RenewalRoute = "multiple_identities"
		}
		return row, meta, nil
	}
	view, _, err := a.identityApplicationCore(ctx, tenant, identities[0])
	if err != nil {
		return row, meta, err
	}
	if view.Certificate == nil || view.Certificate.ID != c.ID || view.Certificate.Fingerprint != c.Fingerprint || c.Status != "active" {
		meta.RenewalRoute = "not_current_certificate"
		return row, meta, nil
	}
	meta.RenewalRoute = "current_identity"
	// A restricted export can leave this installation for inspection. It must
	// never turn a hidden approval policy or previous manager into empty defaults.
	if !applicationSectionAllowed(ctx, tenant, authz.ProfilesRead) ||
		!applicationSectionAllowed(ctx, tenant, authz.IssuersRead) ||
		!applicationSectionAllowed(ctx, tenant, authz.ConnectorsRead) ||
		!applicationSectionAllowed(ctx, tenant, authz.OwnersRead) {
		meta.RenewalRoute = "restricted_renewal_settings"
	} else if view.Profile == nil || view.Destination == nil || view.Issuer.ID == "" {
		meta.RenewalRoute = "incomplete_renewal_settings"
	} else {
		row.InventoryOnly = false
	}
	if view.Profile != nil {
		row.Policy = view.Profile.Name
		required := a.gate.RequireApproval || view.Profile.RequiresApproval
		row.ApprovalRequired = &required
	}
	if view.Destination != nil {
		row.Target = view.Destination.Name
		if view.Destination.VerifyAddress != "" {
			row.Endpoints = []string{view.Destination.VerifyAddress}
		}
	}
	if view.Issuer.Source != "" && view.Issuer.ID != "" && applicationSectionAllowed(ctx, tenant, authz.IssuersRead) {
		row.CAAccount = view.Issuer.Name
		if row.CAAccount == "" {
			row.CAAccount = view.Issuer.Source + "/" + view.Issuer.ID
		}
	}
	return row, meta, nil
}
