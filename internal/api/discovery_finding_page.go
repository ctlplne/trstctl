// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/base64"
	"errors"
	"net/http"
	"strings"

	googleuuid "github.com/google/uuid"

	"trstctl.com/trstctl/internal/store"
)

// Preserve ID-only cursors for existing clients. Other orders get a distinct
// prefix so reusing a cursor under a different ordering cannot skip findings.
func findingCursorPrefix(order string) string {
	if order == "" || order == "id" {
		return ""
	}
	return "finding:" + order + ":"
}

func encodeFindingCursor(order, id string) string {
	return encodeCursor(findingCursorPrefix(order) + id)
}

func discoveryFindingPage(r *http.Request) (int, string, store.DiscoveryFindingFilter, error) {
	filter, err := discoveryFindingFilterFromQuery(r)
	if err != nil {
		return 0, "", filter, err
	}
	limit, err := pageLimit(r)
	if err != nil {
		return 0, "", filter, err
	}
	q := r.URL.Query()
	if len(q["order"]) > 1 {
		return 0, "", filter, errors.New("supply only one finding order")
	}
	filter.Order = q.Get("order")
	switch filter.Order {
	case "", "id", "risk_asc", "risk_desc", "ref_asc", "ref_desc":
	default:
		return 0, "", filter, errors.New("order must be id, ref_asc, ref_desc, risk_asc or risk_desc")
	}
	cursor := q.Get("cursor")
	if cursor == "" {
		return limit, store.ZeroUUID, filter, nil
	}
	bad := errors.New("invalid cursor for this finding order")
	if len(cursor) > 128 {
		return 0, "", filter, bad
	}
	raw, err := base64.RawURLEncoding.DecodeString(cursor)
	id, ok := strings.CutPrefix(string(raw), findingCursorPrefix(filter.Order))
	parsed, parseErr := googleuuid.Parse(id)
	if err != nil || !ok || parseErr != nil || parsed.String() != id || parsed == googleuuid.Nil {
		return 0, "", filter, bad
	}
	return limit, id, filter, nil
}
