// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/cbom"
)

type ApplicationTicketStatus struct {
	RequestID      string               `json:"request_id"`
	Selection      cbom.TicketSelection `json:"selection"`
	Status         string               `json:"status"`
	Attempts       int                  `json:"attempts"`
	ResultReviewID string               `json:"result_review_id,omitempty"`
	CatalogFile    string               `json:"catalog_file,omitempty"`
	CatalogDigest  string               `json:"catalog_sha256,omitempty"`
}

type ApplicationTickets interface {
	Queue(context.Context, string, string, cbom.TicketSelection, func() error) (ApplicationTicketStatus, error)
	Status(context.Context, string, string) (ApplicationTicketStatus, error)
}

func WithApplicationTickets(t ApplicationTickets) Option {
	return func(c *config) { c.applicationTickets = t }
}

// CurrentTicketUpdate is shared by admission and delivery. The selected
// action has to follow from the live comparison at both points in time.
func (a *API) CurrentTicketUpdate(ctx context.Context, tenantID string, selection cbom.TicketSelection) (cbom.ApplicationCatalog, cbom.TicketUpdate, error) {
	var cat cbom.ApplicationCatalog
	var update cbom.TicketUpdate
	facts, h, err := a.store.ApplicationEstateWithPilots(ctx, tenantID, selection.ApplicationID, "", applicationPilots(cat, false))
	if err != nil {
		return cat, update, err
	}
	if h.Active == "" || h.Active != selection.ReviewID {
		return cat, update, cbom.ErrTicketChanged
	}
	if err := json.Unmarshal(h.Catalog, &cat); err != nil {
		return cat, update, err
	}
	e := applicationEstate{TenantID: tenantID, ApplicationID: cat.ApplicationID, AsOf: time.Now().UTC()}
	bill := cbom.NewApplicationBill(tenantID)
	readings := make([]cbom.ApplicationReading, 0, len(facts))
	for i := range facts {
		item, err := a.readApplicationIdentity(ctx, e, &facts[i], bill)
		if err != nil {
			return cat, update, err
		}
		readings = append(readings, item.ApplicationReading)
	}
	result, err := cbom.CompareInventory(e.AsOf, cat, readings)
	if err != nil {
		return cat, update, err
	}
	update, err = cat.TicketUpdate(result, selection)
	return cat, update, err
}

func (a *API) ticketAccess(w http.ResponseWriter, r *http.Request, write bool) (string, bool) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return "", false
	}
	if !a.allowCatalogAccess(r, tenantID, write) {
		a.writeError(w, errStatus(http.StatusForbidden, "Ticket synchronization requires access to the application inventory and its review."))
		return "", false
	}
	if a.applicationTickets == nil {
		a.writeError(w, errStatus(http.StatusServiceUnavailable, "Application ticket synchronization is unavailable."))
		return "", false
	}
	w.Header().Set("Cache-Control", "no-store")
	return tenantID, true
}

//trstctl:mutation
func (a *API) syncApplicationTicket(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.ticketAccess(w, r, true); !ok {
		return
	}
	key := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, key, func(ctx context.Context, tenantID string) (int, any, error) {
		var raw json.RawMessage
		var sel cbom.TicketSelection
		if decodeJSON(r, &raw) != nil || cbom.DecodeTicketSelection(raw, &sel) != nil || !sel.Valid() || !validCatalogApplication(sel.ApplicationID) {
			return 0, nil, errStatus(400, "Choose the application, active review, case, scope digest and ticket action.")
		}
		receipt, err := a.applicationTickets.Queue(ctx, tenantID, key, sel, func() error {
			if err := a.requirePrivateEgressPermission(ctx, tenantID); err != nil {
				return err
			}
			p, err := a.principal(r)
			if err != nil || a.checkABAC(ctx, r, p, authz.PrivateEgress, authz.Scope{TenantID: tenantID}) != nil {
				return errStatus(403, "This ticket system requires private network access.")
			}
			return nil
		})
		switch {
		case errors.Is(err, cbom.ErrTicketChanged):
			return 0, nil, errWithStatus(http.StatusConflict, err)
		case errors.Is(err, ErrTicketBinding):
			return 0, nil, errWithStatus(http.StatusUnprocessableEntity, err)
		}
		return http.StatusAccepted, receipt, err
	})
}

var ErrTicketBinding = errors.New("enable a ticket binding for this tenant, application and ticket system")

func (a *API) readApplicationTicket(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.ticketAccess(w, r, false)
	if !ok {
		return
	}
	ids := r.URL.Query()["request_id"]
	if len(ids) != 1 || ids[0] == "" {
		a.writeError(w, errStatus(400, "Choose one ticket request ID."))
		return
	}
	out, err := a.applicationTickets.Status(r.Context(), tenantID, ids[0])
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, out)
}

func applicationTicketSelectionSchema() *Schema {
	return object(map[string]*Schema{"application_id": str(), "review_id": str(), "case_id": str(), "scope_digest": str(), "action": {Type: "string", Enum: []string{"refresh", "reassign", "reopen", "review", "confirm"}}}, "application_id", "review_id", "case_id", "scope_digest", "action")
}
func applicationTicketStatusSchema() *Schema {
	return object(map[string]*Schema{"request_id": str(), "selection": ref("ApplicationTicketSelection"), "status": str(), "attempts": {Type: "integer"}, "result_review_id": str(), "catalog_file": str(), "catalog_sha256": str()}, "request_id", "selection", "status", "attempts")
}
