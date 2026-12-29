// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The customer reads everything a work session changed, through every route that it can change
// something with, page by page, also after the session ended. One sign-in to the session lasts
// under an hour.
func TestServedWorkSessionChangesAreAllListed(t *testing.T) {
	h, work, call, customer := providerWorkspace(t)
	if code, body := call(http.MethodPost, "/v1/secret/data/payments/db", "changes-vault",
		map[string]any{"data": map[string]string{"password": "changed-by-the-provider"}}); code >= http.StatusMultipleChoices {
		t.Fatalf("a write through the Vault-compatible route = %d %.200s", code, body)
	}
	for i := range 55 {
		if code, body := call(http.MethodPost, "/api/v1/owners", "changes-owner-"+strconv.Itoa(i),
			map[string]any{"kind": "team", "name": fmt.Sprintf("Team %d", i), "email": fmt.Sprintf("team%d@customer.example", i)}); code != http.StatusCreated {
			t.Fatalf("owner %d = %d %.200s", i, code, body)
		}
	}
	// Entering again asks the provider's sign-in again, so one sign-in is short.
	_, fresh := enterProviderWorkspaceFor(t, h, "other@msp.example", 8*60)
	code, body := fresh(http.MethodGet, "/auth/me", "", nil)
	var me struct {
		ProviderWork struct {
			ExpiresAt time.Time `json:"expires_at"`
		} `json:"provider_work"`
	}
	if code != http.StatusOK || json.Unmarshal(body, &me) != nil || me.ProviderWork.ExpiresAt.IsZero() ||
		time.Until(me.ProviderWork.ExpiresAt) > 46*time.Minute {
		t.Errorf("a sign-in to a work session of eight hours = %d %s", code, body)
	}
	if code, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/tenant/provider-work/"+work.ID+"/end", customer, "changes-end", nil); code != http.StatusOK {
		t.Fatalf("end = %d %s", code, body)
	}
	var paths []string
	for cursor, pages := "", 0; ; pages++ {
		code, body := doBearer(t, h.ts, http.MethodGet, "/api/v1/tenant/provider-work/"+work.ID+"/changes?limit=20&cursor="+cursor, customer, "", nil)
		var page struct {
			Items []struct {
				Path string `json:"path"`
			} `json:"items"`
			NextCursor string `json:"next_cursor"`
		}
		if code != http.StatusOK || json.Unmarshal(body, &page) != nil || pages > 5 {
			t.Fatalf("page %d = %d %.300s", pages, code, body)
		}
		for _, item := range page.Items {
			paths = append(paths, item.Path)
		}
		if cursor = page.NextCursor; cursor == "" {
			break
		}
	}
	if len(paths) != 56 || !strings.HasPrefix(paths[0], "/v1/secret/data/") {
		t.Errorf("the customer reads %d changes, first %v; want the 56 that were made, the Vault write first", len(paths), paths[:min(1, len(paths))])
	}
}
