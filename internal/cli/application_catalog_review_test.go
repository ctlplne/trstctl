// SPDX-License-Identifier: BUSL-1.1

package cli_test

import (
	"net/http"
	"net/url"
	"testing"

	"trstctl.com/trstctl/internal/cli"
)

func TestApplicationCoverageExportNamesTheExactReview(t *testing.T) {
	var got capture
	srv := mockServer(t, http.StatusOK, `{"signed_bom":"signed-snapshot"}`, &got)
	env := cli.Env{Server: srv.URL, Token: "fixture", Tenant: "tenant-a", HTTPClient: srv.Client()}
	for _, bad := range [][]string{{"--review-id", "r1"}, {"--application-id", "orders"}} {
		if code, _, _ := run(t, append([]string{"cbom", "export-application"}, bad...), env, ""); code == 0 || got.Method != "" {
			t.Fatal("requested an ambiguous export")
		}
	}
	code, _, stderr := run(t, []string{"cbom", "export-application", "--application-id", "orders/shop", "--review-id", "r+1"}, env, "")
	q, err := url.ParseQuery(got.Query)
	if err != nil || code != 0 || q.Get("review_id") != "r+1" || q.Get("application_id") != "orders/shop" || got.Method != "GET" || got.Path != "/api/v1/cbom/application/export" {
		t.Fatalf("application export lost its scope, exit=%d %s", code, stderr)
	}
	if code, _, _ := run(t, []string{"cbom", "verify-application", "--catalog", "list.json", "--export", "proof.json"}, cli.Env{}, ""); code != 2 {
		t.Fatal("an offline report needs a trusted public key")
	}
}

func TestApplicationReviewBindsCatalogAndPreviousDecision(t *testing.T) {
	var got capture
	srv := mockServer(t, http.StatusOK, `{"review_id":"review-2"}`, &got)
	env := cli.Env{Server: srv.URL, Token: "fixture", Tenant: "tenant-a", HTTPClient: srv.Client()}
	file := "{\n  \"application_id\": \"commerce\"\n}\n"
	if code, _, _ := run(t, []string{"cbom", "review-catalog", "-f", "-"}, env, file); code == 0 || got.Method != "" {
		t.Fatal("unreviewed file sent without the comparison digest")
	}
	code, _, stderr := run(t, []string{"--idempotency-key", "review-catalog-2", "cbom", "review-catalog", "--previous-review-id", "review-1", "--catalog-sha256", "sha256:abc", "-f", "-"}, env, file)
	q, err := url.ParseQuery(got.Query)
	if err != nil || code != 0 || q.Get("catalog_sha256") != "sha256:abc" || q.Get("previous_review_id") != "review-1" || got.Method != "POST" || got.Path != "/api/v1/cbom/application/reviews" || string(got.Body) != file || got.Header.Get("Idempotency-Key") != "review-catalog-2" {
		t.Fatalf("review lost file, digest or predecessor, exit=%d %s", code, stderr)
	}
	code, _, stderr = run(t, []string{"cbom", "application", "--application-id", "commerce", "--review-id", "review-1"}, env, "")
	q, err = url.ParseQuery(got.Query)
	if err != nil || code != 0 || q.Get("review_id") != "review-1" || q.Get("application_id") != "commerce" || got.Method != "GET" || got.Path != "/api/v1/cbom/application" {
		t.Fatalf("earlier review unavailable, exit=%d %s", code, stderr)
	}
}

func TestApplicationTicketSyncCLI(t *testing.T) {
	var got capture
	srv := mockServer(t, http.StatusAccepted, `{"status":"queued"}`, &got)
	env := cli.Env{Server: srv.URL, Token: "fixture", Tenant: "tenant-a", HTTPClient: srv.Client()}
	body := `{"application_id":"orders","case_id":"case1","review_id":"r1","scope_digest":"scope","action":"reopen"}`
	code, _, stderr := run(t, []string{"--idempotency-key", "review-ticket", "cbom", "sync-ticket", "-f", "-"}, env, body)
	if code != 0 || got.Path != "/api/v1/cbom/application/tickets" || got.Method != "POST" || string(got.Body) != body || got.Header.Get("Idempotency-Key") != "review-ticket" {
		t.Fatalf("could not request the reviewed ticket change, exit=%d %s", code, stderr)
	}
	code, _, stderr = run(t, []string{"cbom", "ticket-sync", "--request-id", "review-1"}, env, "")
	if code != 0 || got.Path != "/api/v1/cbom/application/tickets" || got.Method != "GET" || got.Query != "request_id=review-1" {
		t.Fatalf("could not inspect the ticket receipt, exit=%d %s", code, stderr)
	}
}

func TestApplicationRecheckUsesReviewedScope(t *testing.T) {
	var got capture
	srv := mockServer(t, http.StatusAccepted, `{"request_id":"request-1","expected":3,"queued_at":"2026-01-01T01:04:00Z"}`, &got)
	env := cli.Env{Server: srv.URL, Token: "fixture", Tenant: "tenant-a", HTTPClient: srv.Client()}
	file := `{"review_id":"orders-v1","expected_fingerprint":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}`
	code, _, stderr := run(t, []string{"--idempotency-key", "orders-check-1", "identities", "application", "recheck", "app-1", "-f", "-"}, env, file)
	if code != 0 || got.Method != "POST" || got.Path != "/api/v1/identities/app-1/application/backends/verify" || string(got.Body) != file || got.Header.Get("Idempotency-Key") != "orders-check-1" {
		t.Fatalf("recheck lost scope or retry key, exit=%d %s", code, stderr)
	}
}
