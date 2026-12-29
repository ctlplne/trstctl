// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

// B3-05: one expiry case's history is one query. expiry_case=<certificate>
// returns the team notice, the personal request and the backup escalation of
// that certificate, in order, and no other certificate's notices.
func TestServedExpiryCaseHistoryIsOneQuery(t *testing.T) {
	f := setupWritableResponder(t)
	other := signedNotificationCertificate(t, f.h, f.ownerID, "other-"+responseName, 5*24*time.Hour)
	f.run(t)
	first := f.notice(t, "expiry-person:"+f.cert.ID)
	f.respond(t, first, "alex", "accept", "case-accept", 200)
	f.respond(t, first, "alex", "handoff", "case-handoff", 200)
	if err := f.h.srv.Drain(t.Context()); err != nil {
		t.Fatal(err)
	}
	f.notice(t, "expiry-backup:"+f.cert.ID+":1")
	f.notice(t, "expiry:"+other.ID)

	token := seedScopedTokenSubject(t, f.h.store, f.h.tenant, "case-reader", "notifications:read")
	status, body := secretsReq(t, f.h, http.MethodGet, "/api/v1/notifications?order=asc&limit=100&expiry_case="+f.cert.ID, token, nil)
	if status != http.StatusOK {
		t.Fatalf("case query = %d %s", status, body)
	}
	var page struct {
		Items []struct {
			IdempotencyKey string `json:"idempotency_key"`
			CertificateID  string `json:"certificate_id"`
		} `json:"items"`
	}
	if err := json.Unmarshal(body, &page); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, item := range page.Items {
		key := item.IdempotencyKey
		if !strings.Contains(key, ":"+f.cert.ID) || strings.Contains(key, other.ID) {
			t.Fatalf("the case for %s returned another notice: %q", f.cert.ID, key)
		}
		seen[strings.SplitN(key, ":", 2)[0]] = true
	}
	for _, want := range []string{"expiry", "expiry-person", "expiry-backup"} {
		if !seen[want] {
			t.Errorf("the case history lacks its %s notice: %+v", want, page.Items)
		}
	}
	if status, _ := secretsReq(t, f.h, http.MethodGet, "/api/v1/notifications?expiry_case=expiry.*", token, nil); status != http.StatusBadRequest {
		t.Fatalf("a non-UUID case = %d, want 400", status)
	}
}
