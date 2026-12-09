// SPDX-License-Identifier: LicenseRef-trstctl-EE

package provider

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	corestore "trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/uncertain"
)

// A claimed tenant refuses the release class until it allows it; the provider
// then lists and asks, but the tenant's own approval rule still decides.
func TestProviderUncertainDeliveryNeedsTheReleaseClassOnAClaimedTenant(t *testing.T) {
	st, log, sink := authorityReplayFixture(t)
	customer := CustomerID("release-class")
	projectTenantFixture(t, st, Tenant{ID: customer, Slug: "release-class", Name: "release-class", Status: TenantActive})
	registerCoreCustomerFixture(t, st, log, customer)
	actor := Operator{ID: "op-1", Email: "op@provider.example", MFA: true, Role: OperatorAdmin}
	s := NewService(Config{
		License: providerLicense(t, 10), Store: NewPGStore(st), Mutations: sink, Clock: fixedClock(),
		Delegations: fullyDelegated("op-1", customer), TenantPermissions: NewPGStore(st),
	})
	ctx := ContextWithMutationKey(context.Background(), "release-class-key")

	// No service attached: an allowed caller still gets the clear unavailable answer.
	if _, err := s.ListTenantUncertainDeliveries(ctx, actor, customer, "", 10); !errors.Is(err, ErrUncertainDeliveriesUnavailable) {
		t.Fatalf("unclaimed list without a service = %v, want unavailable", err)
	}

	now := time.Now().UTC()
	if err := st.WithTenant(ctx, customer, func(tx pgx.Tx) error {
		return st.ApplyTenantMemberUpsertedTx(ctx, tx, corestore.TenantMember{TenantID: customer, Subject: "alice",
			Roles: []string{"admin"}, Source: "manual", Status: "active", CreatedAt: now, UpdatedAt: now, EventSequence: 1})
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ListTenantUncertainDeliveries(ctx, actor, customer, "", 10); !errors.Is(err, ErrForbidden) {
		t.Fatalf("claimed list = %v, want refusal", err)
	}
	if _, err := s.RequestTenantUncertainRelease(ctx, actor, customer, "1", uncertain.ReleaseInput{}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("claimed release request = %v, want refusal", err)
	}

	if err := st.WithTenant(ctx, customer, func(tx pgx.Tx) error {
		return st.ApplyProviderPermissionsSetTx(ctx, tx, corestore.ProviderPermissions{TenantID: customer,
			Operations: map[string]string{"release": "allow"}, SetBy: "alice", SetAt: now})
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ListTenantUncertainDeliveries(ctx, actor, customer, "", 10); !errors.Is(err, ErrUncertainDeliveriesUnavailable) {
		t.Fatalf("allowed list = %v, want to pass the permission check and reach the service", err)
	}
}

// A customer's unknown receiver outcome stops an otherwise-authorized erasure.
// With the customer's consent, the provider asks to release exactly that row;
// an independent customer administrator approves before the provider can erase.
func TestProviderApprovedDeliveryReleaseUnblocksOffboarding(t *testing.T) {
	ctx := t.Context()
	st, log, sink := authorityReplayFixture(t, events.WithRequiredPrivacyEventPolicies())
	id := CustomerID("approved-delivery-offboard")
	now := time.Now().UTC()
	tenant := Tenant{ID: id, Slug: "approved-delivery-offboard", Name: "Snapshot customer", Status: TenantActive, CreatedAt: now, UpdatedAt: now}
	if _, err := sink.Append(ctx, "provision", AuditTenantProvisioned, id, AuthorityEvent{Tenant: &tenant, EffectiveAt: now}); err != nil {
		t.Fatal(err)
	}
	for _, op := range []Operation{OpRead, OpOffboard} {
		if _, err := sink.Append(ctx, "grant-"+string(op), EventDelegationGranted, id, AuthorityEvent{Delegation: &DelegationMutation{OperatorID: "op-1", CustomerID: id, Operation: op, GrantedBy: "admin"}, EffectiveAt: now}); err != nil {
			t.Fatal(err)
		}
	}
	registerCoreCustomerFixture(t, st, log, id)
	runtime := NewAuthorityRuntime(st, log)
	proj := projections.New(st, runtime.ProjectionOptions...)
	const admin = "customer-admin@example.test"
	customerCtx := events.ContextWithActor(ctx, events.Actor{Subject: admin, Roles: []string{"admin"}})
	apply := func(kind string, data any) {
		t.Helper()
		raw, err := json.Marshal(data)
		if err != nil {
			t.Fatal(err)
		}
		ev, err := log.Append(customerCtx, events.Event{TenantID: id, Type: kind, Data: raw})
		if err != nil {
			t.Fatal(err)
		}
		if err := proj.Apply(customerCtx, ev); err != nil {
			t.Fatal(err)
		}
	}
	apply(projections.EventTenantMemberUpserted, projections.TenantMemberUpserted{Subject: admin, Roles: []string{"admin"}, Source: "manual"})
	apply(projections.EventProviderPermissionsSet, projections.ProviderPermissionsSet{Operations: map[string]string{"release": "allow", "offboard": "allow"}, SetBy: admin, SetAt: now})
	outbox := orchestrator.NewOutbox(st, orchestrator.WithMaxAttempts(1))
	orch := orchestrator.NewOrchestrator(log, st, outbox, orchestrator.WithProjector(proj))
	h := NewHandler(Config{License: providerLicense(t, 10), Store: NewPGStore(st), Mutations: runtime.Mutations, Idempotency: orchestrator.NewIdempotency(st), Authenticator: authorityAuthenticator{}, Delegations: NewPGDelegationSource(st), TenantPermissions: NewPGStore(st), UncertainDeliveries: uncertain.New(orch), Offboarding: NewTenantOffboarder(st, log, orch, runtime.Mutations)})
	const dest = "test.provider-billing"
	if err := st.WithTenant(ctx, id, func(tx pgx.Tx) error {
		_, err := outbox.Enqueue(ctx, tx, orchestrator.Entry{TenantID: id, Destination: dest, IdempotencyKey: "billing-row", Payload: []byte("{}")})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	claimed, err := outbox.DispatchOneScoped(ctx, orchestrator.HandlerFunc(func(context.Context, orchestrator.Message) error { return errors.New("receiver acknowledgment lost") }), orchestrator.DestinationScope{IncludeDestinations: []string{dest}})
	if !claimed || err != nil {
		t.Fatalf("dispatch = %t, %v", claimed, err)
	}
	request := func(method, path, key string, body any, want int) []byte {
		t.Helper()
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequestWithContext(ctx, method, "/provider/v1/tenants/"+id+path, strings.NewReader(string(raw)))
		req.Header.Set("Authorization", "Bearer requester")
		if key != "" {
			req.Header.Set("Idempotency-Key", key)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != want {
			t.Fatalf("%s %s = %d %s; want %d", method, path, w.Code, w.Body.String(), want)
		}
		return w.Body.Bytes()
	}
	if got := request(http.MethodPost, "/offboard", "blocked-offboard", map[string]string{}, http.StatusConflict); !strings.Contains(string(got), "customer_outcome_uncertain") {
		t.Fatalf("wrong offboarding refusal: %s", got)
	}
	var list uncertain.Page
	if err := json.Unmarshal(request(http.MethodGet, "/uncertain-deliveries", "", nil, http.StatusOK), &list); err != nil || len(list.Items) != 1 || list.Items[0].Destination != dest {
		t.Fatalf("deliveries = %+v, %v", list, err)
	}
	path := "/uncertain-deliveries/" + strconv.FormatInt(list.Items[0].Ref, 10) + "/release"
	in := map[string]string{"reason": "customer reconciled the billing record", "acknowledge": uncertain.Acknowledgment}
	select {
	case <-time.After(orch.UncertainDeliveryMinAge()):
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	var pending uncertain.ReleaseResult
	if err := json.Unmarshal(request(http.MethodPost, path, "request-release", in, http.StatusAccepted), &pending); err != nil || pending.ApprovalRequestID == "" || pending.State != "pending_approval" {
		t.Fatalf("pending = %+v, %v", pending, err)
	}
	if _, err := orch.RecordOperationApprovalDecision(customerCtx, id, orchestrator.OperationApprovalDecision{RequestID: pending.ApprovalRequestID, IntentDigest: pending.IntentDigest, Approver: admin, Decision: corestore.ApprovalDecisionApprove}); err != nil {
		t.Fatal(err)
	}
	in["approval_request_id"] = pending.ApprovalRequestID
	var released uncertain.ReleaseResult
	if err := json.Unmarshal(request(http.MethodPost, path, "execute-release", in, http.StatusOK), &released); err != nil || released.ReleasedMarkers != 1 || released.ReleasedBy != "provider:op-1" || released.ApprovalRequestID != pending.ApprovalRequestID || len(released.Approvers) != 1 || released.Approvers[0] != admin {
		t.Fatalf("release = %+v, %v", released, err)
	}
	request(http.MethodPost, "/offboard", "completed-offboard", map[string]string{}, http.StatusNoContent)
	if _, err := NewPGStore(st).Tenant(ctx, id); !errors.Is(err, ErrNotFound) {
		t.Fatalf("customer still present: %v", err)
	}
	var releaseSeq, offboardSeq uint64
	if err := log.Replay(ctx, 0, func(ev events.Event) error {
		if ev.TenantID == id {
			switch ev.Type {
			case projections.EventOutboxUncertainDeliveryReleased:
				releaseSeq = ev.Sequence
			case projections.EventTenantOffboarded:
				offboardSeq = ev.Sequence
			}
		}
		return nil
	}); err != nil || releaseSeq == 0 || offboardSeq <= releaseSeq {
		t.Fatalf("release %d then offboard %d, %v", releaseSeq, offboardSeq, err)
	}
}
