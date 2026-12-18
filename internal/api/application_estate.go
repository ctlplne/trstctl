// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	gouuid "github.com/google/uuid"

	"trstctl.com/trstctl/internal/buildinfo"
	"trstctl.com/trstctl/internal/cbom"
	"trstctl.com/trstctl/internal/store"
)

type estateIdentity struct {
	cbom.ApplicationReading
	Name      string `json:"name"`
	OwnerName string `json:"owner_name"`
}

type applicationEstate struct {
	ActiveReviewID  string                          `json:"active_review_id,omitempty"`
	CatalogReview   *store.ApplicationCatalogReview `json:"catalog_review,omitempty"`
	ReviewedCatalog *cbom.ApplicationCatalog        `json:"reviewed_catalog,omitempty"`
	Changes         []cbom.CatalogChange            `json:"catalog_changes,omitempty"`
	TenantID        string                          `json:"tenant_id"`
	ApplicationID   string                          `json:"application_id"`
	AsOf            time.Time                       `json:"as_of"`
	Identities      []estateIdentity                `json:"identities"`
	CatalogSHA256   string                          `json:"catalog_sha256,omitempty"`
	Comparison      *cbom.CatalogComparison         `json:"comparison,omitempty"`
}

// Compare a file or a specific reviewed inventory to current evidence.
// Historical inventories never impersonate past listener observations.
func (a *API) readApplicationEstate(w http.ResponseWriter, r *http.Request) {
	a.applicationSnapshot(w, r, false)
}

func (a *API) exportApplicationCoverage(w http.ResponseWriter, r *http.Request) {
	a.applicationSnapshot(w, r, true)
}

func (a *API) applicationSnapshot(w http.ResponseWriter, r *http.Request, export bool) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	if !a.allowCatalogAccess(r, tenantID, false) {
		a.writeError(w, errStatus(http.StatusForbidden, "Application inventory requires identity, owner, certificate, connector and risk read access."))
		return
	}
	var version string
	if export {
		version, ok = a.exportSpec(w, r)
		if !ok {
			return
		}
	}
	var cat cbom.ApplicationCatalog
	out := applicationEstate{TenantID: tenantID, Identities: []estateIdentity{}}
	q := r.URL.Query()
	selected := q.Get("review_id")
	if export && (r.Method != http.MethodGet || selected == "") {
		a.writeError(w, errStatus(http.StatusBadRequest, "Select the saved review to export."))
		return
	}
	if export && a.pqcCampaignSigner == nil {
		a.writeError(w, errStatus(http.StatusServiceUnavailable, "CBOM export signing is not configured"))
		return
	}
	if ids, has := q["review_id"]; has && (len(ids) != 1 || selected == "" || len(selected) > 128 || r.Method != http.MethodGet) {
		a.writeError(w, errStatus(400, "Select one saved review for an application."))
		return
	}
	preview := r.Method == http.MethodPost
	if preview {
		var err error
		cat, out.CatalogSHA256, err = readEstateCatalog(r, tenantID)
		if err != nil {
			a.writeError(w, err)
			return
		}
		out.ApplicationID = cat.ApplicationID
	} else if ids := q["application_id"]; len(ids) == 1 {
		out.ApplicationID = ids[0]
	}
	if !validCatalogApplication(out.ApplicationID) {
		a.writeError(w, errStatus(http.StatusBadRequest, "Provide one application ID."))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	facts, history, err := a.store.ApplicationEstateWithPilots(ctx, tenantID, out.ApplicationID, selected, applicationPilots(cat, preview))
	if errors.Is(err, store.ErrCatalogReviewMissing) {
		a.writeError(w, errStatus(404, "No matching catalog review for this application."))
		return
	}
	if errors.Is(err, store.ErrApplicationTooLarge) {
		a.writeError(w, errStatus(http.StatusUnprocessableEntity, "The application exceeds 250 certificate identities or 1,500 listeners. No partial result was calculated."))
		return
	}
	if err != nil {
		a.writeError(w, err)
		return
	}
	out.ActiveReviewID = history.Active
	var previous cbom.ApplicationCatalog
	if history.Active != "" {
		if preview {
			if err := json.Unmarshal(history.Catalog, &previous); err != nil {
				a.writeError(w, err)
				return
			}
		} else {
			if err := json.Unmarshal(history.Catalog, &cat); err != nil {
				a.writeError(w, err)
				return
			}
			out.CatalogReview = &history.Selected
			out.CatalogSHA256 = history.Selected.CatalogSHA256
			out.ReviewedCatalog = &cat
			if len(history.Previous) > 0 {
				if err := json.Unmarshal(history.Previous, &previous); err != nil {
					a.writeError(w, err)
					return
				}
			}
		}
	}
	if preview || out.CatalogReview != nil {
		out.Changes = cbom.CatalogChanges(previous, cat)
	}
	out.AsOf = time.Now().UTC()
	bill := cbom.NewApplicationBill(tenantID)
	readings := make([]cbom.ApplicationReading, 0, len(facts))
	for i := range facts {
		item, err := a.readApplicationIdentity(ctx, out, &facts[i], bill)
		if err != nil {
			a.writeError(w, err)
			return
		}
		out.Identities = append(out.Identities, item)
		readings = append(readings, item.ApplicationReading)
	}
	if preview || out.CatalogReview != nil {
		result, err := cbom.CompareInventory(out.AsOf, cat, readings)
		if err != nil {
			a.writeError(w, errWithStatus(http.StatusBadRequest, err))
			return
		}
		out.Comparison = &result
	}
	w.Header().Set("Cache-Control", "no-store")
	if export {
		if out.CatalogReview == nil || out.Comparison == nil || out.CatalogReview.ReviewID != selected {
			a.writeError(w, errStatus(http.StatusNotFound, "No matching catalog review for this application."))
			return
		}
		proof := cbom.ApplicationProof{
			Version: 1, AsOf: out.AsOf, ActiveReviewID: out.ActiveReviewID,
			Selected: cbom.ReviewedScope{Review: *out.CatalogReview, Catalog: cat},
			Changes:  out.Changes, Readings: readings, Comparison: *out.Comparison,
			Limits: cat.EvidenceLimits(),
		}
		if history.Predecessor != nil {
			proof.Previous = &cbom.ReviewedScope{Review: *history.Predecessor, Catalog: previous}
		}
		doc, err := bill.CoverageDocument(cbom.CycloneDXMeta{SpecVersion: version, SerialUUID: gouuid.NewString(), GeneratedAt: out.AsOf, ToolVersion: buildinfo.Version()}, proof)
		if err != nil {
			a.writeError(w, err)
			return
		}
		a.writeSignedCBOM(w, doc)
		return
	}
	a.writeJSON(w, http.StatusOK, out)
}

func validateEstateCatalog(cat cbom.ApplicationCatalog) error {
	identities, listeners := 0, 0
	for _, service := range cat.Services {
		identities += len(service.Certificates)
		for _, cert := range service.Certificates {
			listeners += len(cert.Targets)
			if len(cert.Targets) > store.MaxApplicationBackends {
				return store.ErrApplicationTooLarge
			}
		}
	}
	if identities > store.MaxApplicationIdentities || listeners > store.MaxApplicationListeners || len(cat.Services) > store.MaxApplicationIdentities {
		return store.ErrApplicationTooLarge
	}
	return cat.Validate()
}

func applicationPilots(cat cbom.ApplicationCatalog, preview bool) func(store.CatalogHistory) (map[string]store.ApplicationPilotRef, error) {
	return func(history store.CatalogHistory) (map[string]store.ApplicationPilotRef, error) {
		if !preview {
			if len(history.Catalog) == 0 {
				return nil, nil
			}
			if err := json.Unmarshal(history.Catalog, &cat); err != nil {
				return nil, err
			}
		}
		if err := cat.Validate(); err != nil {
			return nil, err
		}
		refs := map[string]store.ApplicationPilotRef{}
		for _, s := range cat.Services {
			for _, c := range s.Certificates {
				if c.Pilot != nil {
					refs[c.IdentityID] = store.ApplicationPilotRef{ID: c.Pilot.ID, Rollback: c.Direction == "rollback"}
				}
			}
		}
		return refs, nil
	}
}

// Use the issuer of the actual leaf, including the restored predecessor.
// The authority typed into a pilot cannot supply this fact.
func (a *API) readApplicationIdentity(ctx context.Context, e applicationEstate, f *store.ApplicationIdentityFacts, bill *cbom.ApplicationBill) (estateIdentity, error) {
	item := estateIdentity{Name: f.Name, OwnerName: f.OwnerName}
	item.Status = f.Status
	item.Version = 1
	item.TenantID = e.TenantID
	item.GeneratedAt = e.AsOf
	item.IdentityID = f.ID
	item.Owner = &cbom.ReadingOwner{ID: f.OwnerID, Application: e.ApplicationID, Service: f.Service, Environment: f.Environment}
	if f.Bound != "" {
		item.Destination = &cbom.ReadingDestination{TargetID: f.Bound, Revision: f.Revision, Enabled: f.Enabled, Fingerprint: f.Delivery.Fingerprint, Status: f.Delivery.DeliveryStatus(), At: f.Delivery.DeliveredAt}
	}
	for _, pair := range []struct {
		cert   *store.Certificate
		result **cbom.LeafEvidence
	}{{&f.Current, &item.Current}, {&f.Previous, &item.Predecessor}} {
		if pair.cert.ID != "" {
			leaf, err := bill.AddLeaf(*pair.cert)
			if err != nil {
				return estateIdentity{}, err
			}
			*pair.result = &leaf
		}
	}
	if f.Pilot != nil {
		cert := f.Current
		if f.PilotRollback {
			cert = f.Previous
		}
		evidence := &cbom.PilotEvidence{Observation: cbom.SnapshotPilot(*f.Pilot), SignedReport: f.Pilot.SignedReport}
		if cert.ID != "" && cert.TenantID == e.TenantID {
			if cert.IssuingExternalCAID != "" {
				evidence.Issuer = cert.IssuingExternalCAID
			} else if a.certRevocationAuthority != nil {
				if authority, err := a.certRevocationAuthority(ctx, cert); err == nil {
					evidence.Issuer = authority
				}
			}
		}
		item.Pilot = evidence
	}
	item.Verification = cbom.EvaluateApplication(e.AsOf, e.TenantID, f.Bound, f.Review, f.Members, f.Current, f.Previous, f.Current.ID != "", f.Delivery, f.Readings)
	return item, nil
}
