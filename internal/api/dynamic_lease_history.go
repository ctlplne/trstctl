// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/base64"
	"net/http"
	"strings"
	"time"

	googleuuid "github.com/google/uuid"

	"trstctl.com/trstctl/internal/dynsecret"
	"trstctl.com/trstctl/internal/store"
)

type dynamicLeaseHistoryPage struct {
	Items      []store.DynamicLeaseReceipt `json:"items"`
	NextCursor string                      `json:"next_cursor,omitempty"`
}

func leaseHistoryPosition(value string) (time.Time, string, error) {
	if value == "" {
		return time.Time{}, "", nil
	}
	invalid := errStatus(http.StatusBadRequest, "invalid lease history cursor")
	if len(value) > 128 {
		return time.Time{}, "", invalid
	}
	raw, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil {
		return time.Time{}, "", invalid
	}
	stamp, id, ok := strings.Cut(string(raw), "\x00")
	parsed, err := time.Parse(time.RFC3339Nano, stamp)
	if !ok || err != nil || parsed.IsZero() || len(id) != 42 || !strings.HasPrefix(id, "lease-") || googleuuid.Validate(id[6:]) != nil {
		return time.Time{}, "", invalid
	}
	return parsed.UTC(), id, nil
}

// listMyDynamicSecretLeases recovers even a lost first reply without
// accepting a caller-supplied subject or replaying an issue command.
func (a *API) listMyDynamicSecretLeases(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if a.secrets == nil || a.secrets.be.Store == nil || a.store == nil {
		a.writeProblem(w, secretsDisabledProblem())
		return
	}
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	principal, err := requestPrincipalSubject(r.Context())
	if err != nil {
		a.writeError(w, err)
		return
	}
	limit, err := pageLimit(r)
	if err != nil {
		a.writeError(w, errWithStatus(http.StatusBadRequest, err))
		return
	}
	before, id, err := leaseHistoryPosition(r.URL.Query().Get("cursor"))
	if err != nil {
		a.writeError(w, err)
		return
	}
	configured, err := a.visibleDynamicSecretProviders(r.Context(), tenantID, a.secrets.configuredDynamicSecretProviders(tenantID))
	if err != nil {
		a.writeError(w, err)
		return
	}
	providers := make([]string, 0, len(configured))
	for _, p := range configured {
		providers = append(providers, p.ID)
	}
	rows, err := a.secrets.be.Store.ListRequestedDynamicLeases(r.Context(), tenantID, principal, providers, dynsecret.DecoyRole, before, id, limit+1)
	if err != nil {
		a.writeError(w, err)
		return
	}
	page := dynamicLeaseHistoryPage{Items: rows}
	if len(rows) > limit {
		page.Items = rows[:limit]
		last := rows[limit-1]
		page.NextCursor = encodeCursor(last.RequestedAt.UTC().Format(time.RFC3339Nano) + "\x00" + last.ID)
	}
	a.writeJSON(w, http.StatusOK, page)
}
