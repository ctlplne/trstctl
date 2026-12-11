// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"net/url"
	"reflect"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
)

func TestServedCertificateExpiryQueueHonorsBothDatesThroughPagination(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	token := seedScopedToken(t, h.store, h.tenant, "certs:read", "certs:write")
	for i, name := range []string{"first", "second", "third", "fourth"} {
		host := name + ".expiry-queue.test"
		pem := servedHealthLeafPEM(t, h, host, time.Duration(i+1)*24*time.Hour)
		ingestServedHealthCertificate(t, h, token, "expiry-queue-"+name, pem, "import", host)
	}
	type item struct {
		ID       string `json:"id"`
		Deadline string `json:"not_after"`
	}
	list := func(q url.Values) ([]item, string) {
		t.Helper()
		status, body := secretsReq(t, h, http.MethodGet, "/api/v1/certificates?"+q.Encode(), token, nil)
		var page struct {
			Items []item
			Next  string `json:"next_cursor"`
		}
		if status != http.StatusOK || json.Unmarshal(body, &page) != nil {
			t.Fatalf("read inventory: HTTP %d", status)
		}
		return page.Items, page.Next
	}
	query := url.Values{"q": {"expiry-queue.test"}, "expiring_before": {time.Now().UTC().Add(5 * 24 * time.Hour).Format(time.RFC3339)}}
	all, _ := list(query)
	if len(all) != 4 {
		t.Fatalf("legacy upper-bound query returned %d items", len(all))
	}
	query.Set("expiring_from", all[1].Deadline)
	query.Set("expiring_before", all[3].Deadline)
	query.Set("limit", "1")
	var got []item
	for range len(all) + 1 {
		rows, next := list(query)
		got = append(got, rows...)
		if next == "" {
			break
		}
		query.Set("cursor", next)
	}
	if !reflect.DeepEqual(got, all[1:3]) {
		t.Fatalf("bounded expiry queue returned %v, want %v", got, all[1:3])
	}
	for _, bounds := range []url.Values{
		{"expiring_from": {"tomorrow"}, "expiring_before": {all[1].Deadline}},
		{"expiring_from": {all[1].Deadline}},
		{"expiring_from": {all[2].Deadline}, "expiring_before": {all[1].Deadline}},
	} {
		status, _ := secretsReq(t, h, http.MethodGet, "/api/v1/certificates?"+bounds.Encode(), token, nil)
		if status != http.StatusBadRequest {
			t.Fatalf("invalid expiry bounds accepted: HTTP %d", status)
		}
	}
}
