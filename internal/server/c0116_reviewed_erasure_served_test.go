// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/crypto/jose"
)

// C0116: a subject erasure runs only over the records its caller reviewed. A
// request with no review fingerprint is refused, one whose matched records
// changed since the review is refused, and a retry of an erasure that already
// ran returns its result instead of being measured against erased records.
func TestC0116ErasureIsBoundToItsReview(t *testing.T) {
	if testing.Short() {
		t.Skip("starts an embedded PostgreSQL; skipped in -short")
	}
	ctx := context.Background()
	const (
		tenantID = "11111111-1111-1111-1111-111111111111"
		subject  = "carol+c0116@example.com"
	)
	st := newServerTestStore(t)
	auditKey, err := jose.GenerateRSASigningKey("c0116-reviewed-erasure-audit")
	if err != nil {
		t.Fatalf("generate audit key: %v", err)
	}
	cfg := eventProtectionRuntimeConfigFixture(t)
	log, protection, err := openConfiguredEventSourceFixture(t, cfg, st, auditKey, false, nil)
	if err != nil {
		t.Fatalf("open event log: %v", err)
	}
	defer func() { _ = protection.Close() }()
	registerServerTestTenant(t, st, log, tenantID, "acme")
	adminToken := seedServedAPIToken(t, ctx, st, tenantID, "privacy-admin", []string{
		string(authz.OwnersWrite), string(authz.PrivacyRead), string(authz.PrivacyWrite), string(authz.AccessWrite),
	})
	srv, err := Build(ctx, Deps{Store: st, Log: log, AuditSigningKey: auditKey, eventProtection: protection})
	if err != nil {
		_ = log.Close()
		t.Fatalf("build server: %v", err)
	}
	defer func() { _ = srv.Shutdown(context.Background()) }()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	owner := func(key, name string) {
		t.Helper()
		if code, body := doBearer(t, ts, http.MethodPost, "/api/v1/owners", adminToken, key, map[string]string{
			"kind": "user", "name": name, "email": subject,
		}); code != http.StatusCreated {
			t.Fatalf("create owner = %d body=%s", code, body)
		}
	}
	owner("c0116-owner-1", "Carol One")
	request := map[string]string{"subject": subject, "reason": "data subject request"}

	code, body := doBearer(t, ts, http.MethodPost, "/api/v1/privacy/subject-erasures", adminToken, "c0116-unreviewed", request)
	if code != http.StatusBadRequest || !strings.Contains(string(body), "reviewed_fingerprint") {
		t.Fatalf("erasure with no review = %d body=%s, want 400 naming reviewed_fingerprint", code, body)
	}

	reviewed := reviewedErasure(t, ts, adminToken, request)
	// A second record for the subject appears after the review was read.
	owner("c0116-owner-2", "Carol Two")
	code, body = doBearer(t, ts, http.MethodPost, "/api/v1/privacy/subject-erasures", adminToken, "c0116-stale", reviewed)
	if code != http.StatusConflict || !strings.Contains(string(body), "review it again") {
		t.Fatalf("erasure over a changed selection = %d body=%s, want 409", code, body)
	}
	if list, raw := doBearer(t, ts, http.MethodGet, "/api/v1/privacy/subject-erasures", adminToken, "", nil); list != http.StatusOK || !strings.Contains(string(raw), `"items":[]`) {
		t.Fatalf("a refused erasure left evidence: %d %s", list, raw)
	}

	reviewed = reviewedErasure(t, ts, adminToken, request)
	code, body = doBearer(t, ts, http.MethodPost, "/api/v1/privacy/subject-erasures", adminToken, "c0116-reviewed", reviewed)
	if code != http.StatusCreated || !strings.Contains(string(body), `"owners":2`) {
		t.Fatalf("reviewed erasure = %d body=%s, want 201 over both owners", code, body)
	}
	again, replay := doBearer(t, ts, http.MethodPost, "/api/v1/privacy/subject-erasures", adminToken, "c0116-reviewed", reviewed)
	if again != http.StatusCreated || string(replay) != string(body) {
		t.Fatalf("retry of a completed erasure = %d body=%s, want the first result", again, replay)
	}
}
