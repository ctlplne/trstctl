// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"testing"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/secret"
)

func TestSecretInventoryReachesTheLastPage(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, withSecretsEnabled(t, nil))
	who := seedScopedTokenSubject(t, h.store, h.tenant, "inventory-owner", "secrets:read", "secrets:write")
	const base = "/api/v1/secrets/store"
	for i := 20; i >= 0; i-- {
		name := fmt.Sprintf("qa/store-%02d", i)
		code, body := secretsReqKey(t, h, http.MethodPost, base, who, fmt.Sprintf("add-%02d", i), map[string]any{"name": name, "value": "inventory-fixture"})
		secret.Wipe(body)
		if code != 201 {
			t.Fatalf("create %d: HTTP %d", i, code)
		}
	}
	read := func(suffix string, start, count int) string {
		t.Helper()
		code, body := secretsReq(t, h, http.MethodGet, base+suffix, who, nil)
		defer secret.Wipe(body)
		if bytes.Contains(body, []byte("inventory-fixture")) || bytes.Contains(body, []byte("restricted-fixture")) || bytes.Contains(body, []byte("store-19a/private")) {
			t.Fatal("inventory page included a value or a restricted row")
		}
		var page struct {
			Items []struct {
				Name string `json:"name"`
			} `json:"items"`
			Next string `json:"next_cursor"`
		}
		if e := json.Unmarshal(body, &page); e != nil || code != 200 || len(page.Items) != count {
			t.Fatalf("page starting at %d: HTTP %d, got %d rows, want %d", start, code, len(page.Items), count)
		}
		for i, v := range page.Items {
			if v.Name != fmt.Sprintf("qa/store-%02d", start+i) {
				t.Fatalf("out-of-order inventory entry at position %d", start+i)
			}
		}
		return page.Next
	}
	// A search covers the whole inventory, whatever the case of the text.
	if read("?limit=5&q=STORE-20", 20, 1) != "" || read("?limit=20&q=store", 0, 20) == "" {
		t.Fatal("the search did not page through its matches")
	}
	next := read("?limit=20", 0, 20)
	if next == "" {
		t.Fatal("21 saved secrets, first 20 returned with no continuation")
	}
	// An environment becomes restricted between reads. The newly hidden
	// name sorts between the last visible row and the remaining visible row.
	code, body := secretsReqKey(t, h, http.MethodPost, base, who, "add-between", map[string]any{"name": "qa/store-19a/private", "value": "restricted-fixture"})
	secret.Wipe(body)
	if code != 201 {
		t.Fatalf("add in-between row: HTTP %d", code)
	}
	admin := seedScopedTokenSubject(t, h.store, h.tenant, "workspace-admin", "access:write", "secrets:read", "secrets:write")
	code, body = secretsReqKey(t, h, http.MethodPost, "/api/v1/secrets/projects", admin, "restrict-middle", map[string]any{"slug": "qa", "name": "QA", "environments": []map[string]any{{"slug": "store-19a", "restricted": true}}})
	secret.Wipe(body)
	if code != 201 {
		t.Fatalf("restrict environment: HTTP %d", code)
	}
	if read("?limit=20&cursor="+url.QueryEscape(next), 20, 1) != "" {
		t.Fatal("final page offered a continuation")
	}
	read("?q=private", 0, 0)
	for _, bad := range []string{"!invalid", "AA", "AAE", "wA"} {
		code, body := secretsReq(t, h, http.MethodGet, base+"?cursor="+bad, who, nil)
		secret.Wipe(body)
		if code != 400 {
			t.Fatalf("invalid inventory cursor returned HTTP %d", code)
		}
	}
}
