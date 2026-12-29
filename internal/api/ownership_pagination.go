// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	googleuuid "github.com/google/uuid"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/tenantview"
)

// The row ID is already visible to this reader. Bind the timestamp to that
// exact ID, tenant and path (including the identity for exception history).
// No lookup of the anchor is needed if someone resolves it between pages.
func ownershipPage(r *http.Request, tenantID string, defaultSize int) (store.OwnershipPage, error) {
	q := r.URL.Query()
	size := defaultSize
	if q.Has("limit") {
		n, err := strconv.Atoi(q.Get("limit"))
		if err != nil || n < 1 || n > 500 || len(q["limit"]) != 1 {
			return store.OwnershipPage{}, errStatus(http.StatusBadRequest, "limit must be an integer between 1 and 500")
		}
		size = n
	}
	p := store.OwnershipPage{Limit: size + 1}
	if !q.Has("cursor") {
		return p, nil
	}
	invalid := errStatus(http.StatusBadRequest, "invalid ownership cursor")
	raw := q.Get("cursor")
	if len(raw) > 128 || len(q["cursor"]) != 1 {
		return p, invalid
	}
	id, sealed, ok := strings.Cut(raw, ".")
	if !ok || len(id) != 36 || googleuuid.Validate(id) != nil {
		return p, invalid
	}
	micros, ok := tenantview.OpenCursor(tenantID, r.URL.Path+"|"+id, sealed)
	if !ok || micros == 0 || micros >= 1<<52 {
		return p, invalid
	}
	at := time.UnixMicro(int64(micros)).UTC()
	p.AfterAt, p.AfterID = &at, id
	return p, nil
}

func ownershipCursor(r *http.Request, tenantID, id string, at time.Time) (string, error) {
	micros := at.UnixMicro()
	if micros <= 0 || micros >= 1<<52 {
		return "", errStatus(http.StatusInternalServerError, "ownership page timestamp out of range")
	}
	return id + "." + tenantview.SealCursor(tenantID, r.URL.Path+"|"+id, uint64(micros)), nil
}

func ownershipPageParams(description string) []param {
	return []param{{name: "limit", typ: "integer", desc: description}, {name: "cursor", typ: "string", desc: "Use next_cursor from this list with the same tenant and path."}}
}
