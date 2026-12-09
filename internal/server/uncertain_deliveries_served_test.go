// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/uncertain"

	"net/http"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/config"
)

// The uncertain-delivery routes through the real HTTP surface: administrator
// only, an empty tenant lists nothing, an unknown reference is a 404 and a
// release with no acknowledgment never reaches the data.
func TestServedUncertainDeliveriesAreAdministratorOnly(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	admin := seedScopedTokenSubject(t, h.store, h.tenant, "alice@customer.test", "*")
	reader := seedScopedTokenSubject(t, h.store, h.tenant, "reader@customer.test", "access:read")

	if status, body := secretsReq(t, h, http.MethodGet, "/api/v1/uncertain-deliveries", reader, nil); status != http.StatusForbidden {
		t.Fatalf("list as reader = %d %s, want 403", status, body)
	}
	status, body := secretsReq(t, h, http.MethodGet, "/api/v1/uncertain-deliveries", admin, nil)
	if status != http.StatusOK || !strings.Contains(string(body), `"items"`) {
		t.Fatalf("list as admin = %d %s", status, body)
	}
	in := map[string]any{"reason": "check", "acknowledge": "the remote system may have completed this work"}
	if status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/uncertain-deliveries/1/release", reader, "unc-reader", in); status != http.StatusForbidden {
		t.Fatalf("release as reader = %d %s, want 403", status, body)
	}
	if status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/uncertain-deliveries/987654/release", admin, "unc-unknown", in); status != http.StatusNotFound {
		t.Fatalf("release of an unknown reference = %d %s, want 404", status, body)
	}
}

// A lost receiver acknowledgment leaves a real worker marker in PostgreSQL.
// Two administrators use the public routes to review and release that exact
// marker. Replaying either HTTP command must return its first response.
func TestServedUncertainDeliveryApprovedReleaseAndReplay(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	ctx := t.Context()
	const operator = "alice@customer.test"
	const approver = "bob@customer.test"
	admin := seedScopedTokenSubject(t, h.store, h.tenant, operator, "*")
	reviewer := seedScopedTokenSubject(t, h.store, h.tenant, approver, "*")
	host, _ := mintHostToken(t, h, "host-recovery", "*")
	claimTenant(t, h, operator)
	otherTenant := uuid.NewString()
	registerServerTestTenant(t, h.store, h.log, otherTenant, "Second customer")
	otherAdmin := seedScopedTokenSubject(t, h.store, otherTenant, "other@customer.test", "*")

	const dest = "test.uncertain-billing-notification"
	ob := orchestrator.NewOutbox(h.store, orchestrator.WithMaxAttempts(1))
	if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
		_, err := ob.Enqueue(ctx, tx, orchestrator.Entry{TenantID: h.tenant, Destination: dest, IdempotencyKey: "receipt-lost", Payload: []byte(`{}`)})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	claimed, err := ob.DispatchOneScoped(ctx, orchestrator.HandlerFunc(func(context.Context, orchestrator.Message) error {
		return errors.New("receiver acknowledgment lost")
	}), orchestrator.DestinationScope{IncludePrefixes: []string{dest}})
	if err != nil || !claimed {
		t.Fatalf("dispatch = %v, %v", claimed, err)
	}

	const list = "/api/v1/uncertain-deliveries"
	status, body := secretsReq(t, h, http.MethodGet, list, admin, nil)
	var page uncertain.Page
	if status != http.StatusOK || json.Unmarshal(body, &page) != nil || len(page.Items) != 1 || page.Items[0].Destination != dest || page.Items[0].UnresolvedMarkers != 1 {
		t.Fatalf("list = %d %s", status, body)
	}
	path := list + "/" + strconv.FormatInt(page.Items[0].Ref, 10) + "/release"
	in := map[string]any{"reason": "billing owner checked the receiver", "acknowledge": uncertain.Acknowledgment}
	if code, result := secretsReqKey(t, h, http.MethodPost, path, host, "host-release", in); code != http.StatusForbidden || !bytes.Contains(result, []byte("host_cli")) {
		t.Fatalf("claimed-tenant host release = %d %s", code, result)
	}
	if code, result := secretsReqKey(t, h, http.MethodPost, path, otherAdmin, "other-release", in); code != http.StatusNotFound {
		t.Fatalf("other tenant release = %d %s", code, result)
	}

	// Keep the shipping live-work guard. PostgreSQL records when the attempted
	// delivery started, so a review may begin after its deadline and lease.
	select {
	case <-time.After(h.srv.orch.UncertainDeliveryMinAge()):
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	postTwice := func(key string, want int) uncertain.ReleaseResult {
		t.Helper()
		status, first := secretsReqKey(t, h, http.MethodPost, path, admin, key, in)
		if status != want {
			t.Fatalf("first %s = %d %s", key, status, first)
		}
		status, again := secretsReqKey(t, h, http.MethodPost, path, admin, key, in)
		if status != want || !bytes.Equal(first, again) {
			t.Fatalf("replay %s = %d %s, original %s", key, status, again, first)
		}
		var result uncertain.ReleaseResult
		if err := json.Unmarshal(first, &result); err != nil {
			t.Fatal(err)
		}
		return result
	}
	pending := postTwice("request-release", http.StatusAccepted)
	if pending.State != "pending_approval" || pending.ApprovalRequestID == "" || pending.IntentDigest == "" {
		t.Fatalf("missing request: %+v", pending)
	}
	status, body = secretsReqKey(t, h, http.MethodPost, "/api/v1/approval-requests/"+pending.ApprovalRequestID+"/approvals", reviewer, "review-release", map[string]any{"intent_digest": pending.IntentDigest})
	if status != http.StatusOK {
		t.Fatalf("approval = %d %s", status, body)
	}
	in["approval_request_id"] = pending.ApprovalRequestID
	result := postTwice("execute-release", http.StatusOK)
	if result.State != "released" || result.ApprovalRequestID != pending.ApprovalRequestID || result.IntentDigest != pending.IntentDigest || result.ApprovalStatus != "consumed" || result.ApprovalCount != 1 || result.ReleasedMarkers != 1 || result.ReleasedBy != operator || len(result.Approvers) != 1 || result.Approvers[0] != approver {
		t.Fatalf("wrong release: %+v", result)
	}
	released := 0
	if err := h.log.Replay(ctx, 0, func(ev events.Event) error {
		if ev.Type == projections.EventOutboxUncertainDeliveryReleased && ev.TenantID == h.tenant {
			released++
		}
		return nil
	}); err != nil || released != 1 {
		t.Fatalf("released events = %d, %v", released, err)
	}
	status, body = secretsReq(t, h, http.MethodGet, list, admin, nil)
	if status != http.StatusOK || json.Unmarshal(body, &page) != nil || len(page.Items) != 0 {
		t.Fatalf("list after release = %d %s", status, body)
	}
}
