// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"
)

// A two-minute request cannot depend on finding the correct page among
// unrelated deliveries. Merely reading the notification never accepts it.
func TestServedExpiryNextReplyIsPersonalAcrossPages(t *testing.T) {
	f := setupWritableResponder(t)
	f.run(t)
	f.checkMail(t, 1, 1, 0)
	first := f.notice(t, "expiry-person:"+f.cert.ID)
	id := fmt.Sprint(shownOutboxID(f.h.tenant, first.ID))
	token := func(subject string, perms ...string) string {
		return seedScopedTokenSubject(t, f.h.store, f.h.tenant, subject, perms...)
	}
	alex := token("alex", "notifications:read", "notifications:write")
	other := token("robin", "notifications:read", "notifications:write")
	reader := token("alex", "notifications:read")
	const path = "/api/v1/notifications?limit=1&status=dead"
	const opt = "&include_next_reply=true"
	check := func(who, query, wantID string) {
		t.Helper()
		status, body := secretsReq(t, f.h, http.MethodGet, path+query, who, nil)
		var page struct {
			Items     []json.RawMessage `json:"items"`
			NextReply *struct {
				ID       string `json:"id"`
				Response struct {
					Assigned bool   `json:"assigned_to_you"`
					State    string `json:"state"`
					Deadline string `json:"due_at"`
				} `json:"response"`
			} `json:"next_reply"`
		}
		if status != 200 || json.Unmarshal(body, &page) != nil || page.Items == nil || len(page.Items) != 0 {
			t.Fatalf("expected the same empty failed-delivery page, HTTP %d", status)
		}
		row := page.NextReply
		if wantID == "" {
			if row != nil {
				t.Fatal("returned an unrelated, retired or unrequested action")
			}
			return
		}
		if row == nil || row.ID != wantID || !row.Response.Assigned || row.Response.State != "waiting" || row.Response.Deadline == "" {
			t.Fatalf("no matching personal request for notification %s", wantID)
		}
	}
	check(alex, "", "")
	check(alex, "&include_next_reply=false", "")
	check(other, opt, "")
	check(reader, opt, "")
	check(alex, opt, id)
	f.respond(t, first, "review", "read", "seen-only", 200)
	check(alex, opt, id)
	replacement := f.transferOwner(t)
	f.reassign(t, replacement)
	check(alex, opt, "")
	check(other, opt, "")
	f.run(t)
	second := f.transferReceipt(t, first, replacement, responseBackup)
	check(other, opt, fmt.Sprint(shownOutboxID(f.h.tenant, second.ID)))
	check(alex, opt, "")
	f.respond(t, second, "robin", "accept", "replacement-reply", 200)
	check(other, opt, "")
	for _, bad := range []string{"&include_next_reply=someone", opt + "&include_next_reply=false"} {
		if code, _ := secretsReq(t, f.h, http.MethodGet, path+bad, alex, nil); code != http.StatusBadRequest {
			t.Errorf("ambiguous request selector returned HTTP %d", code)
		}
	}
}

func TestServedExpiryNextReplyOrdersByDeadline(t *testing.T) {
	f := setupWritableResponder(t)
	f.run(t)
	f.checkMail(t, 1, 1, 0)
	first := f.notice(t, "expiry-person:"+f.cert.ID)
	urgent := signedNotificationCertificate(t, f.h, f.ownerID, "urgent.drill.example", 6*time.Hour)
	f.run(t)
	second := f.notice(t, "expiry-person:"+urgent.ID)
	if first.ID >= second.ID || first.ExpiryDue == nil || second.ExpiryDue == nil || !second.ExpiryDue.Before(*first.ExpiryDue) || second.DeliveredAt == nil {
		t.Fatal("expected the later notice to require a reply sooner")
	}
	token := seedScopedTokenSubject(t, f.h.store, f.h.tenant, "alex", "notifications:read", "notifications:write")
	check := func(id int64) {
		t.Helper()
		status, body := secretsReq(t, f.h, http.MethodGet, "/api/v1/notifications?order=asc&limit=1&include_next_reply=true", token, nil)
		var page struct {
			Items      []json.RawMessage `json:"items"`
			NextCursor string            `json:"next_cursor"`
			NextReply  struct {
				ID string `json:"id"`
			} `json:"next_reply"`
		}
		if status != 200 || json.Unmarshal(body, &page) != nil || len(page.Items) != 1 || page.NextCursor == "" || page.NextReply.ID != fmt.Sprint(shownOutboxID(f.h.tenant, id)) {
			t.Fatalf("expected the nearest unanswered request without disturbing pagination, HTTP %d", status)
		}
	}
	check(second.ID)
	f.respond(t, second, "alex", "accept", "urgent-first", 200)
	check(first.ID)
}
