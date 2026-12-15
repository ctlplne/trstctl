// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
)

func TestServedCertificateOrderAcrossPages(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	token := seedScopedToken(t, h.store, h.tenant, "certs:read", "certs:write")
	for i, label := range []string{"zulu", "alpha", "middle", "outside"} {
		host := label + ".order.test"
		group := "scope-01"
		if label == "outside" {
			group = "scope-02"
		}
		pem := servedHealthLeafPEM(t, h, host, time.Duration(i+1)*24*time.Hour)
		ingestServedHealthCertificate(t, h, token, "sort-"+label, pem, "import", group)
	}
	type leaf struct {
		ID      string `json:"id"`
		Subject string `json:"subject"`
		Expires string `json:"not_after"`
	}
	list := func(q url.Values) ([]leaf, string) {
		t.Helper()
		var p struct {
			Items []leaf
			Next  string `json:"next_cursor"`
		}
		code, body := secretsReq(t, h, http.MethodGet, "/api/v1/certificates?"+q.Encode(), token, nil)
		if code != http.StatusOK || json.Unmarshal(body, &p) != nil {
			t.Fatalf("order %q: HTTP %d", q.Get("order"), code)
		}
		return p.Items, p.Next
	}
	q := url.Values{"q": {"SCOPE-01"}, "expiring_before": {time.Now().UTC().Add(6 * 24 * time.Hour).Format(time.RFC3339)}}
	all, _ := list(q)
	if len(all) != 3 || all[0].Subject != "CN=zulu.order.test" || all[1].Subject != "CN=alpha.order.test" || all[2].Subject != "CN=middle.order.test" {
		t.Fatalf("unexpected unmodified expiry queue: %+v", all)
	}
	reject := func(q url.Values) {
		t.Helper()
		code, _ := secretsReq(t, h, http.MethodGet, "/api/v1/certificates?"+q.Encode(), token, nil)
		if code != http.StatusBadRequest {
			t.Errorf("bad order or incompatible cursor returned HTTP %d", code)
		}
	}
	reject(url.Values{"order": {"unknown"}})
	reject(url.Values{"order": {"subject_asc", "expires_desc"}})
	for order, idx := range map[string][]int{
		"subject_asc": {1, 2, 0}, "subject_desc": {0, 2, 1}, "expires_asc": {0, 1, 2}, "expires_desc": {2, 1, 0},
	} {
		t.Run(order, func(t *testing.T) {
			params := url.Values{"q": {"scope-01"}, "limit": {"1"}, "order": {order}}
			var actual []leaf
			for range len(all) + 1 {
				items, next := list(params)
				if len(items) > 1 {
					t.Fatal("ignored page limit")
				}
				actual = append(actual, items...)
				if next == "" {
					break
				}
				if len(actual) == 1 {
					for _, bad := range []url.Values{
						{"q": {"scope-01"}, "cursor": {next}},
						{"q": {"scope-02"}, "order": {order}, "cursor": {next}},
						{"q": {"scope-01"}, "order": {order}, "expiring_before": {q.Get("expiring_before")}, "cursor": {next}},
						{"q": {"scope-01"}, "order": {order}, "cursor": {next, next}},
					} {
						reject(bad)
					}
					other := "expires_desc"
					if order == other {
						other = "expires_asc"
					}
					reject(url.Values{"q": {"scope-01"}, "order": {other}, "cursor": {next}})
				}
				params.Set("cursor", next)
			}
			if !slices.Equal(actual, []leaf{all[idx[0]], all[idx[1]], all[idx[2]]}) {
				t.Fatalf("got %+v in order %s", actual, order)
			}
			params.Del("cursor")
			params.Set("expiring_from", all[0].Expires)
			params.Set("expiring_before", all[2].Expires)
			params.Set("limit", "5")
			scoped, _ := list(params)
			var want []leaf
			for _, n := range idx {
				if n < 2 {
					want = append(want, all[n])
				}
			}
			if !slices.Equal(scoped, want) {
				t.Fatalf("wrong expiry window: got %+v, want %+v", scoped, want)
			}
		})
	}
}
