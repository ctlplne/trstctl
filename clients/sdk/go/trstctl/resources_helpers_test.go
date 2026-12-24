// SPDX-License-Identifier: MPL-2.0

package trstctl

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type seenCall struct {
	method, path, rawQuery, key, body string
}

// recordingServer answers every route with a canned body and records the
// request. pendingAnswers is how many approval-list answers still hold "ap-1".
func recordingServer(t *testing.T, pendingAnswers *int) (*Client, func() []seenCall) {
	t.Helper()
	var mu sync.Mutex
	var calls []seenCall
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		mu.Lock()
		calls = append(calls, seenCall{r.Method, r.URL.Path, r.URL.RawQuery, r.Header.Get("Idempotency-Key"), string(raw)})
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/api/v1/approval-requests":
			mu.Lock()
			*pendingAnswers--
			held := *pendingAnswers >= 0
			mu.Unlock()
			if held {
				_, _ = w.Write([]byte(`{"items":[{"id":"ap-1","status":"pending"}]}`))
				return
			}
			_, _ = w.Write([]byte(`{"items":[]}`))
		case r.Method == http.MethodDelete:
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/profiles" && strings.Contains(string(raw), `"held"`):
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"approval_id":"ap-9","state":"awaiting_approval","resource":"profile:held"}`))
		case r.Method == http.MethodPost:
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":"p-1","name":"web","version":4,"active":true}`))
		default:
			_, _ = w.Write([]byte(`{"id":"x-1","name":"web","version":2,"items":[{"name":"apps/a","version":1}]}`))
		}
	}))
	t.Cleanup(srv.Close)
	client := New(srv.URL, "trst_test-token", WithRetry(RetryPolicy{MaxAttempts: 1}))
	return client, func() []seenCall {
		mu.Lock()
		defer mu.Unlock()
		return append([]seenCall(nil), calls...)
	}
}

func TestOwnerProfileCertificateAndSecretListHelpersUseServedRoutes(t *testing.T) {
	pending := 0
	client, calls := recordingServer(t, &pending)
	ctx := context.Background()

	if _, err := client.GetOwner(ctx, "o-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.UpdateOwnerKeyed(ctx, "o-1", OwnerRequest{Kind: "team", Name: "sre", Environment: "prod"}, "k-up"); err != nil {
		t.Fatal(err)
	}
	if err := client.DeleteOwnerKeyed(ctx, "o-1", "k-del"); err != nil {
		t.Fatal(err)
	}
	change, err := client.CreateProfileKeyed(ctx, ProfileRequest{Name: "web", Spec: map[string]any{"max_validity": "24h"}, ExpectedActiveVersion: 3}, "k-prof")
	if err != nil || change.Profile == nil || change.Profile.Version != 4 {
		t.Fatalf("CreateProfile = %+v, %v", change, err)
	}
	held, err := client.CreateProfile(ctx, ProfileRequest{Name: "held", Spec: map[string]any{}})
	if err != nil || held.Profile != nil || held.ApprovalID != "ap-9" {
		t.Fatalf("held profile change = %+v, %v", held, err)
	}
	if _, err := client.ListProfiles(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := client.GetProfileVersion(ctx, "web", 2); err != nil {
		t.Fatal(err)
	}
	if _, err := client.GetCertificate(ctx, "c-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.ListSecrets(ctx, ListOptions{Limit: 5}); err != nil {
		t.Fatal(err)
	}

	got := map[string]seenCall{}
	for _, c := range calls() {
		got[c.method+" "+c.path] = c
	}
	for _, want := range []string{
		"GET /api/v1/owners/o-1", "PUT /api/v1/owners/o-1", "DELETE /api/v1/owners/o-1", "POST /api/v1/profiles",
		"GET /api/v1/profiles", "GET /api/v1/profiles/web/versions/2", "GET /api/v1/certificates/c-1", "GET /api/v1/secrets/store",
	} {
		if _, ok := got[want]; !ok {
			t.Errorf("no request %q in %v", want, got)
		}
	}
	if got["PUT /api/v1/owners/o-1"].key != "k-up" || got["DELETE /api/v1/owners/o-1"].key != "k-del" {
		t.Errorf("idempotency keys not kept: %+v", got)
	}
	for _, c := range calls() {
		if c.method == http.MethodPost && strings.Contains(c.body, `"web"`) {
			var body map[string]any
			_ = json.Unmarshal([]byte(c.body), &body)
			if body["expected_active_version"] != float64(3) || c.key != "k-prof" {
				t.Errorf("profile request = %+v, want expected_active_version 3 and key k-prof", c)
			}
		}
	}
	if got["GET /api/v1/secrets/store"].rawQuery != "limit=5" {
		t.Errorf("secret list query = %q", got["GET /api/v1/secrets/store"].rawQuery)
	}
	if _, err := client.GetOwner(ctx, "../x"); err == nil {
		t.Error("an owner id that names another path was accepted")
	}
}

func TestWaitForApprovalPollsPendingUntilTheRequestLeaves(t *testing.T) {
	pending := 2
	client, calls := recordingServer(t, &pending)
	if err := client.WaitForApproval(context.Background(), "ap-1", 5*time.Second, time.Millisecond); err != nil {
		t.Fatal(err)
	}
	polls := 0
	for _, c := range calls() {
		if c.path == "/api/v1/approval-requests" {
			polls++
			if !strings.Contains(c.rawQuery, "status=pending") {
				t.Errorf("poll query = %q, want status=pending", c.rawQuery)
			}
		}
	}
	if polls != 3 {
		t.Errorf("polls = %d, want 3", polls)
	}
}

func TestWaitForApprovalTimesOutWhileStillPending(t *testing.T) {
	pending := 1 << 30
	client, _ := recordingServer(t, &pending)
	err := client.WaitForApproval(context.Background(), "ap-1", 40*time.Millisecond, 5*time.Millisecond)
	if err == nil || !strings.Contains(err.Error(), "still pending") {
		t.Fatalf("error = %v", err)
	}
}
