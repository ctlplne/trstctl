// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/cbom"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/store"
)

type estateIdentity struct {
	cbom.ApplicationReading
	Name      string `json:"name"`
	OwnerName string `json:"owner_name"`
}

type applicationEstate struct {
	TenantID      string                  `json:"tenant_id"`
	ApplicationID string                  `json:"application_id"`
	AsOf          time.Time               `json:"as_of"`
	Identities    []estateIdentity        `json:"identities"`
	CatalogSHA256 string                  `json:"catalog_sha256,omitempty"`
	Comparison    *cbom.CatalogComparison `json:"comparison,omitempty"`
}

// Membership is always read from the tenant. POST supplies expectations for
// comparison only. Neither route saves a catalog or initiates a rollout.
func (a *API) readApplicationEstate(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	principal, err := a.principal(r)
	if !ok || err != nil {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	scope := authz.Scope{TenantID: tenantID}
	for _, p := range []authz.Permission{authz.IdentitiesRead, authz.OwnersRead, authz.CertsRead, authz.ConnectorsRead, authz.RiskRead} {
		if !principal.Can(p, scope) || a.checkABAC(r.Context(), r, principal, p, scope) != nil {
			a.writeError(w, errStatus(http.StatusForbidden, "Application inventory requires identity, owner, certificate, connector and risk read access."))
			return
		}
	}
	var cat cbom.ApplicationCatalog
	out := applicationEstate{TenantID: tenantID, Identities: []estateIdentity{}}
	if r.Method == http.MethodPost {
		// Hash the exact submitted bytes, including a final newline. The
		// bounded REST decoder trims whitespace around a RawMessage.
		var wire bytes.Buffer
		defer func() { secret.Wipe(wire.Bytes()) }()
		body := r.WithContext(r.Context())
		if r.Body != nil {
			body.Body = io.NopCloser(io.TeeReader(r.Body, &wire))
		}
		var raw json.RawMessage
		if err := decodeJSON(body, &raw); err != nil {
			a.writeError(w, err)
			return
		}
		if err := cbom.DecodeApplicationCatalog(raw, &cat); err != nil || cat.TenantID != tenantID {
			a.writeError(w, errStatus(http.StatusBadRequest, "Choose a version 1 application catalog for this tenant with unique, lowercase fields."))
			return
		}
		if err := validateEstateCatalog(cat); err != nil {
			a.writeError(w, errWithStatus(http.StatusBadRequest, err))
			return
		}
		out.ApplicationID = cat.ApplicationID
		out.CatalogSHA256 = "sha256:" + crypto.SHA256Hex(wire.Bytes())
	} else if values := r.URL.Query()["application_id"]; len(values) == 1 {
		out.ApplicationID = values[0]
	}
	if out.ApplicationID == "" || len(out.ApplicationID) > 512 || strings.TrimSpace(out.ApplicationID) != out.ApplicationID || strings.ContainsAny(out.ApplicationID, "\r\n\x00") {
		a.writeError(w, errStatus(http.StatusBadRequest, "Provide one application ID."))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	facts, err := a.store.ApplicationEstate(ctx, tenantID, out.ApplicationID)
	if errors.Is(err, store.ErrApplicationTooLarge) {
		a.writeError(w, errStatus(http.StatusUnprocessableEntity, "The application exceeds 250 certificate identities or 1,500 listeners. No partial result was calculated."))
		return
	}
	if err != nil {
		a.writeError(w, err)
		return
	}
	out.AsOf = time.Now().UTC()
	readings := make([]cbom.ApplicationReading, 0, len(facts))
	for i := range facts {
		item, err := out.readIdentity(&facts[i])
		if err != nil {
			a.writeError(w, err)
			return
		}
		out.Identities = append(out.Identities, item)
		readings = append(readings, item.ApplicationReading)
	}
	if r.Method == http.MethodPost {
		result, err := cbom.CompareApplication(out.AsOf, cat, readings)
		if err != nil {
			a.writeError(w, errWithStatus(http.StatusBadRequest, err))
			return
		}
		for i := range result.Gaps {
			if result.Gaps[i].Reason == "missing_export" {
				result.Gaps[i].Reason = "missing_identity"
			}
		}
		out.Comparison = &result
	}
	w.Header().Set("Cache-Control", "no-store")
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

func (e applicationEstate) readIdentity(f *store.ApplicationIdentityFacts) (estateIdentity, error) {
	item := estateIdentity{Name: f.Name, OwnerName: f.OwnerName}
	item.Status = f.Status
	item.Version = 1
	item.TenantID = e.TenantID
	item.GeneratedAt = e.AsOf
	item.IdentityID = f.ID
	item.Owner = &cbom.ReadingOwner{ID: f.OwnerID, Application: e.ApplicationID, Service: f.Service, Environment: f.Environment}
	if f.Bound != "" {
		item.Destination = &cbom.ReadingDestination{TargetID: f.Bound, Revision: f.Revision, Enabled: f.Enabled, Fingerprint: f.Delivery.Fingerprint, Status: f.Delivery.ReceiptStatus, At: f.Delivery.DeliveredAt}
	}
	bill := cbom.NewApplicationBill(e.TenantID)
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
	item.Verification = evaluateApplication(e.AsOf, e.TenantID, f.Bound, f.Review, f.Members, f.Current, f.Previous, f.Current.ID != "", f.Delivery, f.Readings)
	return item, nil
}
