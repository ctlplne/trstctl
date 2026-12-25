// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/attest"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/events"
)

// pamRacePost sends one activation and reports the status. It never calls
// t.Fatal, so it may run in a goroutine.
func pamRacePost(h *servedHarness, token, key string, body []byte) (int, string) {
	req, err := http.NewRequest(http.MethodPost, h.ts.URL+"/api/v1/access/sessions", bytes.NewReader(body))
	if err != nil {
		return 0, err.Error()
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Idempotency-Key", key)
	resp, err := h.ts.Client().Do(req)
	if err != nil {
		return 0, err.Error()
	}
	defer func() { _ = resp.Body.Close() }()
	data, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(data)
}

func pamTargetRoleCount(t *testing.T, adminDSN string) int {
	t.Helper()
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, adminDSN)
	if err != nil {
		t.Fatalf("connect target PostgreSQL: %v", err)
	}
	defer func() { _ = conn.Close(ctx) }()
	var n int
	if err := conn.QueryRow(ctx, `SELECT count(*) FROM pg_roles WHERE rolname LIKE 'trstctl\_pam%'`).Scan(&n); err != nil {
		t.Fatalf("count target roles: %v", err)
	}
	return n
}

// One approval opens at most one session, however many clients activate it at
// the same moment with different Idempotency-Keys.
func TestServedPAMOneApprovalOpensOneSessionUnderRace(t *testing.T) {
	pgDSN, stopPG := startPAMPostgres(t)
	defer stopPG()
	seedPAMPostgresTable(t, pgDSN)
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		wirePAMPostgresProvider(d, pamPostgresAdminFileRef(t, pgDSN), time.Minute)
		d.PAM = PAMConfig{
			Enabled: true, MaxTTL: time.Minute, Attestors: []attest.Attestor{servedPAMAttestor{}},
			PostgresTargets: []PAMPostgresTarget{{
				TenantID: servedTestTenant, ID: "pg-race", ProviderID: "pam-pg-provider", AllowedRoles: []string{"readonly"},
			}},
		}
	})
	startServedExternalCADispatcher(t, h)
	ctx, stop := context.WithCancel(context.Background())
	t.Cleanup(stop)
	go h.srv.RunPAMSessionExpiry(ctx)
	requester := seedScopedTokenSubject(t, h.store, h.tenant, "pam-race-requester", "access:write", "access:read")
	reviewerOne := seedScopedTokenSubject(t, h.store, h.tenant, "pam-race-reviewer-one", "access:approve")
	reviewerTwo := seedScopedTokenSubject(t, h.store, h.tenant, "pam-race-reviewer-two", "access:approve")

	const rounds = 8
	for round := 0; round < rounds; round++ {
		req := map[string]any{
			"target_type": "postgres", "target_id": "pg-race", "role": "readonly", "reason": "race test",
			"method": "stub_pam", "payload_base64": base64.StdEncoding.EncodeToString([]byte("genuine")), "ttl_seconds": 30,
		}
		pamRaceApprove(t, h, requester, reviewerOne, reviewerTwo, "race-"+uuid.NewString(), req)
		body, err := json.Marshal(req)
		if err != nil {
			t.Fatal(err)
		}
		const clients = 2
		statuses := make([]int, clients)
		texts := make([]string, clients)
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := 0; i < clients; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				statuses[i], texts[i] = pamRacePost(h, requester, "race-key-"+uuid.NewString(), body)
			}()
		}
		close(start)
		wg.Wait()
		t.Logf("round %d: statuses %v", round, statuses)
		created := 0
		for _, status := range statuses {
			if status == http.StatusCreated {
				created++
			}
		}
		if created != 1 {
			t.Fatalf("round %d: %d clients got a session, want exactly 1: %v %q", round, created, statuses, texts)
		}
		if got := pamEventCount(t, h, "pam.session.started"); got != round+1 {
			t.Fatalf("round %d: the record shows %d sessions, want %d", round, got, round+1)
		}
		if got := pamTargetRoleCount(t, pgDSN); got != round+1 {
			t.Fatalf("round %d: the target holds %d roles, want %d", round, got, round+1)
		}
	}
}

// A first try that fails on the target gives its approval back while a second
// client activates the same approval. Whatever the order, the approval opens
// one session and leaves one role on the target.
func TestServedPAMFailedFirstTryAndSecondClientOpenOneSession(t *testing.T) {
	pgDSN, stopPG := startPAMPostgres(t)
	defer stopPG()
	seedPAMPostgresTable(t, pgDSN)
	adminURL, err := url.Parse(pgDSN)
	if err != nil {
		t.Fatal(err)
	}
	caFile := adminURL.Query().Get("sslrootcert")
	hiddenCA := caFile + ".hidden"
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		wirePAMPostgresProvider(d, pamPostgresAdminFileRef(t, pgDSN), time.Minute)
		d.PAM = PAMConfig{
			Enabled: true, MaxTTL: time.Minute, Attestors: []attest.Attestor{servedPAMAttestor{}},
			PostgresTargets: []PAMPostgresTarget{{
				TenantID: servedTestTenant, ID: "pg-race", ProviderID: "pam-pg-provider", AllowedRoles: []string{"readonly"},
			}},
		}
	})
	startServedExternalCADispatcher(t, h)
	ctx, stop := context.WithCancel(context.Background())
	t.Cleanup(stop)
	go h.srv.RunPAMSessionExpiry(ctx)
	requester := seedScopedTokenSubject(t, h.store, h.tenant, "pam-race2-requester", "access:write", "access:read")
	reviewerOne := seedScopedTokenSubject(t, h.store, h.tenant, "pam-race2-reviewer-one", "access:approve")
	reviewerTwo := seedScopedTokenSubject(t, h.store, h.tenant, "pam-race2-reviewer-two", "access:approve")

	const rounds = 6
	for round := 0; round < rounds; round++ {
		req := map[string]any{
			"target_type": "postgres", "target_id": "pg-race", "role": "readonly", "reason": "race test",
			"method": "stub_pam", "payload_base64": base64.StdEncoding.EncodeToString([]byte("genuine")), "ttl_seconds": 30,
		}
		pamRaceApprove(t, h, requester, reviewerOne, reviewerTwo, "race2-"+uuid.NewString(), req)
		body, err := json.Marshal(req)
		if err != nil {
			t.Fatal(err)
		}
		// The target does not trust its certificate until the first release is recorded.
		if err := os.Rename(caFile, hiddenCA); err != nil {
			t.Fatal(err)
		}
		releasesBefore := pamEventCount(t, h, "pam.session.activation_released")
		requestedBefore := pamEventCount(t, h, "pam.session.activation_requested")
		restored := make(chan struct{})
		go func() {
			defer close(restored)
			for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
				if pamEventCountQuiet(h, "pam.session.activation_released") > releasesBefore {
					break
				}
			}
			_ = os.Rename(hiddenCA, caFile)
		}()
		const clients = 2
		statuses := make([]int, clients)
		texts := make([]string, clients)
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := 0; i < clients; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				if i == 1 {
					// The second client arrives while the first try is at the target.
					for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline) &&
						pamEventCountQuiet(h, "pam.session.activation_requested") <= requestedBefore; time.Sleep(2 * time.Millisecond) {
					}
				}
				statuses[i], texts[i] = pamRacePost(h, requester, "race2-key-"+uuid.NewString(), body)
			}()
		}
		close(start)
		wg.Wait()
		<-restored
		if _, err := os.Stat(filepath.Clean(caFile)); err != nil {
			t.Fatalf("round %d: CA file was not restored: %v", round, err)
		}
		t.Logf("round %d: statuses %v", round, statuses)
		created := 0
		for _, status := range statuses {
			if status == http.StatusCreated {
				created++
			}
		}
		if created == 0 {
			// Both tries ended before the target was trusted again. The approval still stands.
			status, text := pamRacePost(h, requester, "race2-final-"+uuid.NewString(), body)
			if status != http.StatusCreated {
				t.Fatalf("round %d: the approval did not open a session after the failed tries: %d %s (earlier %v %q)", round, status, text, statuses, texts)
			}
			created = 1
		}
		if created != 1 {
			t.Fatalf("round %d: %d clients got a session: %v %q", round, created, statuses, texts)
		}
		if got := pamEventCount(t, h, "pam.session.started"); got != round+1 {
			t.Fatalf("round %d: the record shows %d sessions, want %d", round, got, round+1)
		}
		if got := pamTargetRoleCount(t, pgDSN); got != round+1 {
			t.Fatalf("round %d: the target holds %d roles, want %d", round, got, round+1)
		}
	}
}

func pamEventCountQuiet(h *servedHarness, eventType string) int {
	count := 0
	_ = h.log.Replay(context.Background(), 0, func(e events.Event) error {
		if e.TenantID == h.tenant && e.Type == eventType {
			count++
		}
		return nil
	})
	return count
}

// pamRaceApprove is servedPAMApproveOpen that repeats a step the server asks
// to retry, as a client would while an earlier session ends in the background.
func pamRaceApprove(t *testing.T, h *servedHarness, requester, reviewerOne, reviewerTwo, key string, req map[string]any) {
	t.Helper()
	call := func(method, path, token, idem string, body any) (int, []byte) {
		for attempt := 0; ; attempt++ {
			status, out := secretsReqKey(t, h, method, path, token, idem, body)
			if status != http.StatusServiceUnavailable || attempt >= 40 {
				return status, out
			}
			time.Sleep(250 * time.Millisecond)
		}
	}
	req["request_id"] = uuid.NewString()
	status, body := call(http.MethodPost, "/api/v1/access/session-requests", requester, key+"-request", req)
	if status != http.StatusAccepted {
		t.Fatalf("request PAM review status=%d; body=%s", status, body)
	}
	var pending api.PAMApprovalRequest
	if err := json.Unmarshal(body, &pending); err != nil || pending.ApprovalRequestID == "" {
		t.Fatalf("decode PAM approval request: %v; body=%s", err, body)
	}
	for i, reviewer := range []string{reviewerOne, reviewerTwo} {
		status, body = call(http.MethodPost, "/api/v1/approval-requests/"+pending.ApprovalRequestID+"/approvals", reviewer,
			fmt.Sprintf("%s-review-%d", key, i+1), map[string]any{"intent_digest": pending.IntentDigest})
		if status != http.StatusOK {
			t.Fatalf("review %d status=%d; body=%s", i+1, status, body)
		}
	}
	req["approval_request_id"] = pending.ApprovalRequestID
	req["intent_digest"] = pending.IntentDigest
}
