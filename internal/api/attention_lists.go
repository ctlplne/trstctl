// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"net/http"
	"time"
)

// attentionListResponse is a list of what needs somebody. The first page also
// counts every such row: total (failed or still under way) and failed.
type attentionListResponse struct {
	Items      any    `json:"items"`
	NextCursor string `json:"next_cursor"`
	Total      *int   `json:"total,omitempty"`
	Failed     *int   `json:"failed,omitempty"`
}

// attentionRequested reads attention=true. The attention lists take no other
// filter: they answer one question for the whole tenant.
func attentionRequested(r *http.Request) (bool, error) {
	q := r.URL.Query()
	switch q.Get("attention") {
	case "":
		return false, nil
	case "false":
		return false, nil
	case "true":
		if q.Get("identity_id") != "" || q.Get("idempotency_key") != "" {
			return false, errStatus(http.StatusBadRequest, "attention=true takes no identity_id or idempotency_key")
		}
		return true, nil
	}
	return false, errStatus(http.StatusBadRequest, "attention must be true or false")
}

func (a *API) listConnectorDeliveryAttention(w http.ResponseWriter, r *http.Request, tenantID string, limit int, afterUpdatedAt *time.Time, after string) {
	rows, err := a.store.ListConnectorDeliveryAttentionPage(r.Context(), tenantID, after, afterUpdatedAt, limit)
	if err != nil {
		a.writeError(w, err)
		return
	}
	items := make([]connectorDeliveryResponse, 0, len(rows))
	for _, row := range rows {
		items = append(items, toConnectorDeliveryResponse(row))
	}
	out := attentionListResponse{Items: items}
	if len(rows) == limit {
		out.NextCursor = encodeConnectorReceiptCursor(rows[len(rows)-1])
	}
	if r.URL.Query().Get("cursor") == "" {
		counts, err := a.store.CountConnectorDeliveryAttention(r.Context(), tenantID)
		if err != nil {
			a.writeError(w, err)
			return
		}
		out.Total, out.Failed = &counts.Total, &counts.Failed
	}
	a.writeJSON(w, http.StatusOK, out)
}

func (a *API) listRotationRunAttention(w http.ResponseWriter, r *http.Request, tenantID string, limit int, after string) {
	rows, err := a.store.ListRotationRunAttentionPage(r.Context(), tenantID, after, limit)
	if err != nil {
		a.writeError(w, err)
		return
	}
	items := make([]rotationRunResponse, 0, len(rows))
	for _, row := range rows {
		items = append(items, toRotationRunResponse(row))
	}
	out := attentionListResponse{Items: items}
	if len(rows) == limit {
		out.NextCursor = encodeCursor(rows[len(rows)-1].ID)
	}
	if r.URL.Query().Get("cursor") == "" {
		counts, err := a.store.CountRotationRunAttention(r.Context(), tenantID)
		if err != nil {
			a.writeError(w, err)
			return
		}
		out.Total, out.Failed = &counts.Total, &counts.Failed
	}
	a.writeJSON(w, http.StatusOK, out)
}
