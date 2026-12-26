// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

func queuedApprovalNotice(t *testing.T, h *servedHarness, resource string, ttl time.Duration) (api.ApprovalAuthority, orchestrator.Message) {
	t.Helper()
	ctx := t.Context()
	seedApplicationSecretFixture(t, h.store, h.tenant, resource, []byte("sealed-"+resource))
	checker := storeApprovalChecker{store: h.store, orch: h.srv.orch, required: 1}
	req, approved, why := checker.AuthorizeApproval(ctx, api.ApprovalIntent{
		TenantID: h.tenant, ResourceKind: "secret", ResourceID: "secret:" + resource, ResourceName: resource,
		Action: "rotate", Requester: "requester", FromState: "version:1", ToState: "version:2", TargetVersion: 1,
		Reason: "rotate a service password", EvidenceRefs: []string{"command-sha256:power"}, RequiredApprovals: 1, TTL: ttl,
	})
	if approved || req.RequestID == "" || req.IntentDigest == "" {
		t.Fatalf("opening approval: %s", why)
	}
	rows, err := h.store.ListNotificationOutboxPage(ctx, h.tenant, 0, 100, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		if row.IdempotencyKey == "approval-request:"+req.RequestID && row.Destination == notify.DestinationApproval {
			return req, orchestrator.Message{ID: row.ID, TenantID: h.tenant, Destination: row.Destination, IdempotencyKey: row.IdempotencyKey, Payload: row.Payload}
		}
	}
	t.Fatal("no matching approval notification")
	return req, orchestrator.Message{}
}

func TestApprovalNoticeStopsAfterDecision(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	ctx := t.Context()
	accept, accepted := queuedApprovalNotice(t, h, "approved-test", time.Hour)
	deny, denied := queuedApprovalNotice(t, h, "denied-test", time.Hour)
	_, expired := queuedApprovalNotice(t, h, "expired-test", time.Millisecond)
	_, pending := queuedApprovalNotice(t, h, "pending-test", time.Hour)
	for i, a := range []api.ApprovalAuthority{accept, deny} {
		_, err := h.srv.orch.RecordOperationApprovalDecision(ctx, h.tenant, orchestrator.OperationApprovalDecision{RequestID: a.RequestID, IntentDigest: a.IntentDigest, Approver: "reviewer", Decision: []string{store.ApprovalDecisionApprove, store.ApprovalDecisionDeny}[i]})
		if err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(5 * time.Millisecond)
	attempts := 0
	d := &issuanceDispatcher{store: h.store, notifications: notify.NewDispatcher(), slackApprovals: func(context.Context, string, notify.Alert) (bool, error) { attempts++; return true, nil }}
	ob := orchestrator.NewOutbox(h.store)
	scope := orchestrator.DestinationScope{IncludePrefixes: []string{notify.DestinationApproval}}
	if n, err := ob.DispatchScoped(ctx, d, scope); err != nil || n != 4 {
		t.Fatalf("dispatch count %d error %v", n, err)
	}
	if attempts != 1 {
		t.Errorf("only the open decision may contact Slack, calls %d", attempts)
	}
	for _, msg := range []orchestrator.Message{accepted, denied, expired, pending} {
		row, err := h.store.GetNotificationOutbox(ctx, h.tenant, msg.ID)
		if err != nil {
			t.Fatal(err)
		}
		if msg.ID == pending.ID {
			if row.DeliveredAt == nil {
				t.Error("pending notice lost")
			}
		} else if row.DeliveredAt != nil || row.OutboxStatus != store.OutboxCanceled || row.Status != store.NotificationCanceled || row.Attempts != 1 || row.LastError != "notification_approval_inactive" {
			t.Errorf("stale notice after first attempt: status %q, reason %q, tries %d", row.OutboxStatus, row.LastError, row.Attempts)
		}
	}
	// Even if a payload was copied from another open request, it cannot
	// authorize sending a different request's alert.
	forged := pending
	forged.IdempotencyKey = denied.IdempotencyKey
	before := attempts
	if err := d.Deliver(ctx, forged); !orchestrator.IsDefiniteNoEffect(err) || attempts != before {
		t.Error("accepted mismatched approval")
	}
	before = attempts
	emergency, err := emergencyNotice(h.tenant, "session", "responder", "target", "resource", "operator", "incident", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Deliver(ctx, orchestrator.Message{TenantID: h.tenant, Destination: emergency.Destination, IdempotencyKey: emergency.IdempotencyKey, Payload: emergency.Payload}); err != nil || attempts != before+1 {
		t.Errorf("emergency alert changed: %v", err)
	}
}

func TestServedApprovalNoticeRetry(t *testing.T) {
	ctx := t.Context()
	h := newOperatingServedHarness(t, config.Protocols{})
	req, msg := queuedApprovalNotice(t, h, "test-retry", time.Hour)
	_, open := queuedApprovalNotice(t, h, "test-pending", time.Hour)
	ob := orchestrator.NewOutbox(h.store, orchestrator.WithMaxAttempts(1))
	scope := orchestrator.DestinationScope{IncludePrefixes: []string{notify.DestinationApproval}}
	d := &issuanceDispatcher{store: h.store, notifications: notify.NewDispatcher(&approvalNotificationProbe{err: fmt.Errorf("unreachable")})}
	if n, err := ob.DispatchScoped(ctx, d, scope); err != nil || n != 2 {
		t.Fatalf("initial attempts %d err %v", n, err)
	}
	if _, err := h.srv.orch.RecordOperationApprovalDecision(ctx, h.tenant, orchestrator.OperationApprovalDecision{RequestID: req.RequestID, IntentDigest: req.IntentDigest, Approver: "reviewer", Decision: store.ApprovalDecisionDeny}); err != nil {
		t.Fatal(err)
	}
	blind := seedScopedTokenSubject(t, h.store, h.tenant, "write-only", "notifications:read", "notifications:write", "secrets:write", "certs:issue")
	writer := seedScopedTokenSubject(t, h.store, h.tenant, "reviewer-with-read", "notifications:read", "notifications:write", "secrets:write", "secrets:read")
	for _, m := range []orchestrator.Message{msg, open} {
		path := fmt.Sprintf("/api/v1/notifications/%d/requeue", shownOutboxID(h.tenant, m.ID))
		if code, _ := secretsReqKey(t, h, "POST", path, blind, fmt.Sprintf("deny-blind-%d", m.ID), nil); code != 403 {
			t.Errorf("secret writer without read access retried notification: %d", code)
		}
		code, b := secretsReqKey(t, h, "POST", path, writer, fmt.Sprintf("retry-decision-%d", m.ID), nil)
		row, err := h.store.GetNotificationOutbox(ctx, h.tenant, m.ID)
		if err != nil {
			t.Fatal(err)
		}
		if m.ID == msg.ID {
			if code != 409 || row.OutboxStatus != "failed" || row.HasRetryHistory {
				t.Errorf("closed approval retry returned %d, status %s", code, row.OutboxStatus)
			}
		} else {
			if code < 200 || code >= 300 || row.OutboxStatus != "pending" || !row.HasRetryHistory {
				t.Errorf("pending approval retry returned %d, status %s", code, row.OutboxStatus)
			}
			var result map[string]any
			if json.Unmarshal(b, &result) != nil || result["approval"] != nil {
				t.Error("do not cache reviewer data on a mutation")
			}
		}
	}
}

func TestServedApprovalNoticeContext(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, withMCPWriteToolsEnabled())
	reviewer := seedScopedTokenSubject(t, h.store, h.tenant, "reviewer", "*")
	writer := seedScopedTokenSubject(t, h.store, h.tenant, "requester", "owners:read", "owners:write")
	reader := seedScopedTokenSubject(t, h.store, h.tenant, "inbox", "notifications:read", "notifications:write")
	limited := seedScopedTokenSubject(t, h.store, h.tenant, "issuer", "notifications:read", "certs:issue")
	owner := servedCreateID(t, h, writer, "create-notice", "/api/v1/owners", map[string]any{"kind": "workload", "name": "notice-owner"})
	req := proposeOwnerDeletion(t, h, writer, reviewer, owner, "review-notice")
	type notice struct {
		ID       string         `json:"id"`
		Key      string         `json:"idempotency_key"`
		Subject  string         `json:"subject"`
		Detail   string         `json:"detail"`
		Approval map[string]any `json:"approval"`
	}
	lookup := func(token, want string) string {
		t.Helper()
		code, raw := doBearer(t, h.ts, "GET", "/api/v1/notifications", token, "", nil)
		var response struct{ Items []notice }
		if code != 200 || json.Unmarshal(raw, &response) != nil {
			t.Fatalf("list %d", code)
		}
		for _, n := range response.Items {
			if n.Key != "approval-request:"+req.ID {
				continue
			}
			path := "/api/v1/notifications/" + n.ID
			code, raw = doBearer(t, h.ts, "GET", path, token, "", nil)
			var detail notice
			if code != 200 || json.Unmarshal(raw, &detail) != nil || detail.ID != n.ID {
				t.Fatalf("detail %d", code)
			}
			for _, item := range []notice{n, detail} {
				a := item.Approval
				if want == "" {
					if a != nil || item.Subject != "" || item.Detail != "" {
						t.Error("review context leaked outside the decision domain")
					}
					continue
				}
				if a["status"] != want || a["request_id"] != req.ID || a["resource_id"] != item.Subject || a["resource_kind"] != "mcp_tool" || a["resource_name"] != req.ResourceName || a["operation"] != "deleteOwner" || a["action"] != "execute" || a["expires_at"] == nil || a["intent_digest"] != nil || a["evidence_refs"] != nil {
					t.Errorf("incorrect %s review context, operation %v and status %v", want, a["operation"], a["status"])
				}
			}
			return path
		}
		t.Fatal("missing approval message")
		return ""
	}
	path := lookup(reviewer, "pending")
	lookup(reader, "")
	lookup(limited, "")
	if code, _ := doBearer(t, h.ts, "POST", path+"/requeue", reader, "unauthorized-retry", nil); code != 403 {
		t.Errorf("other domain retry returned %d", code)
	}
	if code, _ := doBearer(t, h.ts, "POST", "/api/v1/approval-requests/"+req.ID+"/approvals", reviewer, "approve-notice", map[string]any{"intent_digest": req.IntentDigest}); code != 200 {
		t.Fatalf("decision %d", code)
	}
	lookup(reviewer, "approved")
	lookup(reader, "")
}
