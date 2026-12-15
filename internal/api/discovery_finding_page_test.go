// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"net/http/httptest"
	"testing"

	"trstctl.com/trstctl/internal/store"
)

func TestDiscoveryFindingPageCursorBindsOrder(t *testing.T) {
	const id = "12345678-1234-1234-1234-123456789abc"
	for _, order := range []string{"", "id", "risk_desc", "risk_asc", "ref_asc", "ref_desc"} {
		r := httptest.NewRequest("GET", "/?limit=17&order="+order, nil)
		limit, after, filter, err := discoveryFindingPage(r)
		if err != nil || limit != 17 || after != store.ZeroUUID || filter.Order != order {
			t.Fatalf("first page order=%q filter=%+v after=%s limit=%d err=%v", order, filter, after, limit, err)
		}
		cursor := encodeFindingCursor(order, id)
		if (order == "" || order == "id") && cursor != encodeCursor(id) {
			t.Fatal("default ID cursor changed")
		}
		r = httptest.NewRequest("GET", "/?limit=5&kind=certificate&order="+order+"&cursor="+cursor, nil)
		limit, after, filter, err = discoveryFindingPage(r)
		if err != nil || limit != 5 || after != id || filter.Order != order || filter.Kind != "certificate" {
			t.Fatalf("continued page for %q got %d %q %+v %v", order, limit, after, filter, err)
		}
		wrong := "risk_desc"
		if order == wrong {
			wrong = "ref_desc"
		}
		if _, _, _, err := discoveryFindingPage(httptest.NewRequest("GET", "/?order="+wrong+"&cursor="+cursor, nil)); err == nil {
			t.Fatal("cursor survived a change of sort")
		}
	}
	for _, q := range []string{"order=arbitrary", "order=risk_asc&order=ref_desc", "limit=101", "cursor=bad", "cursor=" + encodeCursor("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"), "order=ref_asc&cursor=" + encodeFindingCursor("ref_asc", store.ZeroUUID)} {
		if _, _, _, err := discoveryFindingPage(httptest.NewRequest("GET", "/?"+q, nil)); err == nil {
			t.Fatalf("accepted %s", q)
		}
	}
}
