// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
)

// F267: a served API token expires. Without expires_at it gets the deployment's
// maximum lifetime (90 days by default, auth.api_tokens.max_lifetime); a longer
// expiry is refused; a shorter one is kept exactly.
func TestServedAPITokensExpireByDefault(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	admin := seedServedAPIToken(t, context.Background(), h.store, h.tenant, "token-admin", []string{"access:read", "access:write", "certs:read"})
	mint := func(subject, idem string, expiresAt *time.Time) (int, []byte, *time.Time) {
		t.Helper()
		body := map[string]any{"subject": subject, "scopes": []string{"certs:read"}}
		if expiresAt != nil {
			body["expires_at"] = expiresAt.UTC().Format(time.RFC3339)
		}
		code, raw := doBearer(t, h.ts, http.MethodPost, "/api/v1/access/api-tokens", admin, idem, body)
		var got struct {
			ExpiresAt *time.Time `json:"expires_at"`
		}
		_ = json.Unmarshal(raw, &got)
		// Never echo a minted bearer into a failure message.
		var shown map[string]any
		if json.Unmarshal(raw, &shown) == nil {
			delete(shown, "token")
			raw, _ = json.Marshal(shown)
		}
		return code, raw, got.ExpiresAt
	}
	before := time.Now()
	code, raw, expires := mint("token-admin", "f267-default", nil)
	if code != http.StatusCreated {
		t.Fatalf("mint without expires_at = %d body=%s; want 201", code, raw)
	}
	lo, hi := before.Add(90*24*time.Hour-time.Minute), time.Now().Add(90*24*time.Hour+time.Minute)
	if expires == nil || expires.Before(lo) || expires.After(hi) {
		t.Errorf("mint without expires_at stored expiry %v; want about 90 days from now (%v..%v)", expires, lo, hi)
	}
	tooLong := time.Now().Add(400 * 24 * time.Hour)
	if code, raw, _ := mint("token-admin", "f267-long", &tooLong); code != http.StatusUnprocessableEntity || !bytes.Contains(raw, []byte("auth.api_tokens.max_lifetime")) {
		t.Errorf("mint with a 400-day expiry = %d body=%s; want 422 naming auth.api_tokens.max_lifetime", code, raw)
	}
	week := time.Now().Add(7 * 24 * time.Hour).Truncate(time.Second)
	if code, raw, expires := mint("token-admin", "f267-week", &week); code != http.StatusCreated || expires == nil || !expires.Equal(week) {
		t.Errorf("mint with a 7-day expiry = %d expiry=%v body=%s; want 201 keeping %v", code, expires, raw, week)
	}
}

// A pipeline that uses a token stops when the token ends, and nothing said so before. The
// answers to its requests do now, as do the token list and the metric behind an alert.
func TestServedAPITokenSaysThatItEnds(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	ctx := t.Context()
	fresh := seedServedAPIToken(t, ctx, h.store, h.tenant, "token-admin", []string{"access:read"})
	ending := seedServedAPIToken(t, ctx, h.store, h.tenant, "nightly-pipeline", []string{"access:read"})
	end := time.Now().Add(10 * 24 * time.Hour).UTC().Truncate(time.Second)
	if tag, err := h.store.SystemPool().Exec(ctx, `UPDATE api_tokens SET expires_at = $1, created_at = $1::timestamptz - interval '90 days'
		WHERE tenant_id = $2 AND subject = 'nightly-pipeline'`, end, h.tenant); err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("age the token: %v, %d rows", err, tag.RowsAffected())
	}
	list := func(token string) (announced string, marked map[string]bool) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, h.ts.URL+"/api/v1/access/api-tokens", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := h.ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		var page struct {
			Items []struct {
				Subject  string `json:"subject"`
				EndsSoon *bool  `json:"ends_soon"`
			} `json:"items"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&page); err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("list tokens: HTTP %d, %v", resp.StatusCode, err)
		}
		marked = map[string]bool{}
		for _, item := range page.Items {
			marked[item.Subject] = item.EndsSoon != nil && *item.EndsSoon
		}
		return resp.Header.Get("Trstctl-Token-Expires"), marked
	}
	announced, marked := list(ending)
	if announced != end.Format(time.RFC3339) {
		t.Errorf("the answer to the token that ends %s says %q", end.Format(time.RFC3339), announced)
	}
	if !marked["nightly-pipeline"] || marked["token-admin"] {
		t.Errorf("the token list marks %v, want only the pipeline's token", marked)
	}
	if announced, _ := list(fresh); announced != "" {
		t.Errorf("the answer to a token without an end says %q", announced)
	}
	if err := h.srv.sampleEndingTokens(ctx); err != nil {
		t.Fatal(err)
	}
	var metrics bytes.Buffer
	if err := h.srv.registry.WriteProm(&metrics); err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(metrics.Bytes(), []byte("\ntrstctl_api_tokens_ending 1\n")) {
		t.Error("the metric does not count the token that ends")
	}
}
