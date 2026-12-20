// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/attest"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/projections"
)

// A later grant can arrive while the operator is paging through history.
// Equal timestamps must not cause sessions to vanish at the page boundary.
func TestServedPAMSessionHistory(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.PAM = PAMConfig{Enabled: true, MaxTTL: time.Minute, Attestors: []attest.Attestor{servedPAMAttestor{}}}
	})
	reader := seedScopedTokenSubject(t, h.store, h.tenant, "history-reader", "access:read")
	start := time.Now().UTC().Truncate(time.Microsecond)
	id := func(n int) string { return fmt.Sprintf("11111111-1111-4111-8111-%012d", n) }
	record := func(n int, at time.Time) {
		t.Helper()
		err := h.srv.pam.appendProject(context.Background(), h.tenant, projections.EventPAMSessionStarted, projections.PAMSessionStarted{
			ID: id(n), StartedAt: at, ExpiresAt: at.Add(time.Minute), TargetType: "postgres", TargetID: "reports", Role: "reader", Subject: "audited-operator", RequestedBy: "audited-operator", Status: "active", IdempotencyKey: fmt.Sprintf("fixture-%d", n),
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	page := func(limit int, cursor string, want ...int) string {
		t.Helper()
		path := fmt.Sprintf("/api/v1/access/sessions?limit=%d&cursor=%s", limit, url.QueryEscape(cursor))
		status, raw := secretsReq(t, h, http.MethodGet, path, reader, nil)
		var body struct {
			Items []api.PAMSession `json:"items"`
			Next  string           `json:"next_cursor"`
		}
		if status != http.StatusOK || json.Unmarshal(raw, &body) != nil || len(body.Items) != len(want) {
			t.Fatalf("status %d, got %d sessions, want %d", status, len(body.Items), len(want))
		}
		for i, n := range want {
			item := body.Items[i]
			if item.ID != id(n) || item.Postgres != nil || item.SSH != nil || item.Gateway != nil {
				t.Fatalf("unexpected session or credential at position %d", i)
			}
		}
		return body.Next
	}
	if page(1, "") != "" {
		t.Fatal("empty page has a continuation")
	}
	record(1, start.Add(-time.Second))
	record(3, start)
	record(2, start)
	first := page(1, "", 3)
	if first == "" {
		t.Fatal("first of three sessions has no continuation")
	}
	record(4, start.Add(time.Second))
	second := page(1, first, 2)
	if second == "" || second == first || page(1, second, 1) != "" {
		t.Fatal("broken continuation at equal start time or final row")
	}
	if page(2, first, 2, 1) != "" {
		t.Fatal("repeated cursor returned a spurious continuation")
	}
	if page(100, "", 4, 3, 2, 1) != "" {
		t.Fatal("short list has a continuation")
	}
	for _, bad := range []string{"!", base64.RawURLEncoding.EncodeToString([]byte("invalid|" + id(1))), base64.RawURLEncoding.EncodeToString([]byte(start.Format(time.RFC3339Nano) + "|bad"))} {
		code, _ := secretsReq(t, h, http.MethodGet, "/api/v1/access/sessions?cursor="+url.QueryEscape(bad), reader, nil)
		if code != http.StatusUnprocessableEntity {
			t.Errorf("invalid cursor returned HTTP %d", code)
		}
	}
}
