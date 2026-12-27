// SPDX-License-Identifier: LicenseRef-trstctl-EE

package provider

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/auth"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/eventprivacy"
	"trstctl.com/trstctl/internal/eventprotect"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/secrettext"
	"trstctl.com/trstctl/internal/server"
	"trstctl.com/trstctl/internal/store"
)

func TestProviderCompletesOffboardOfAnActivelyProtectedCustomer(t *testing.T) {
	ctx := t.Context()
	st, source := isolatedProviderSource(t)
	source.AuditRetentionFloor = 2 * time.Second
	p := NewAuthorityProjection(st)
	d := server.Deps{Store: st, LicensedProjectionOptions: []projections.Option{projections.WithEventProjection(p)}}
	source.OpenForServer(t, &d)
	p.log = d.Log
	sink := NewEventMutationSink(d.Log, p)
	slug := "protected-offboard"
	id := CustomerID(slug)
	var orch *orchestrator.Orchestrator
	d.ProviderHandlerFactory = func(o *orchestrator.Orchestrator, _ api.ProviderTenantServices) (http.Handler, error) {
		orch = o
		return NewHandler(Config{License: providerLicense(t, 10), Store: NewPGStore(st), Mutations: sink,
			Idempotency: orchestrator.NewIdempotency(st), Delegations: NewPGDelegationSource(st),
			Authenticator: authorityAuthenticator{}, Activity: NewEventLogActivitySource(d.Log),
			Offboarding: NewTenantOffboarder(st, d.Log, o, sink)}), nil
	}
	srv, err := server.Build(ctx, d)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := srv.Shutdown(ctx); err != nil {
			t.Error(err)
		}
	}()
	if err := orch.RegisterTenant(ctx, id, "Protected customer", "protected-registration"); err != nil {
		t.Fatal(err)
	}
	reg, err := orchestrator.ResolveLiveTenantRegistrationAuthority(ctx, d.Log, st, id)
	if err != nil {
		t.Fatal(err)
	}
	raw, hash, err := auth.GenerateAPIToken()
	if err != nil {
		t.Fatal(err)
	}
	defer secret.Wipe(raw)
	if _, err := st.CreateAPIToken(ctx, store.APITokenRecord{TenantID: id, TokenHash: hash, Subject: "retention-admin", MintedBy: "retention-admin",
		Scopes: []string{"privacy:read", "privacy:write"}}); err != nil {
		t.Fatal(err)
	}
	call := func(method, path, bearer, key, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+bearer)
		req.Header.Set("Content-Type", "application/json")
		if key != "" {
			req.Header.Set("Idempotency-Key", key)
		}
		w := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w, req)
		return w
	}
	// Historical plaintext authority must also disappear on a post-erasure rebuild.
	now := time.Now().UTC()
	tenant := Tenant{ID: id, Slug: slug, Name: "Protected customer", Status: TenantActive, CreatedAt: now, UpdatedAt: now}
	if _, err := sink.Append(ctx, "provision", AuditTenantProvisioned, id, AuthorityEvent{Tenant: &tenant, EffectiveAt: now}); err != nil {
		t.Fatal(err)
	}
	const protectionPath = "/api/v1/privacy/event-protection"
	body, err := json.Marshal(api.EventProtectionRequest{RegistrationIdentity: reg.EventID, Retention: "1s"})
	if err != nil {
		t.Fatal(err)
	}
	if w := call(http.MethodPost, protectionPath, secrettext.String(raw), "opt-in", string(body)); w.Code != http.StatusAccepted {
		t.Fatalf("enable protection: %d %s", w.Code, w.Body)
	}
	if err := srv.Drain(ctx); err != nil {
		t.Fatal(err)
	}
	if w := call(http.MethodGet, protectionPath, secrettext.String(raw), "", ""); w.Code != http.StatusOK || !bytes.Contains(w.Body.Bytes(), []byte(`"state":"active"`)) || !bytes.Contains(w.Body.Bytes(), []byte(`"audit_retention_floor":"2s"`)) {
		t.Fatalf("confirm active protection: %d %s", w.Code, w.Body)
	}
	if _, err := sink.Append(ctx, "delegate", EventDelegationGranted, id, AuthorityEvent{Delegation: &DelegationMutation{
		OperatorID: "op-1", CustomerID: id, Operation: OpOffboard, GrantedBy: "admin"}, EffectiveAt: now}); err != nil {
		t.Fatal(err)
	}
	if w := call(http.MethodPost, "/provider/v1/tenants/"+id+"/offboard", "requester", "offboard", "{}"); w.Code != http.StatusNoContent {
		t.Fatalf("offboard protected tenant: %d %s", w.Code, w.Body)
	}
	var request, completion events.EnvelopeMetadata
	head, err := d.Log.LastSequence(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Log.ReplayTenantMetadataTypesThrough(ctx, id, 1, head, []string{AuditTenantErasureRequested, AuditTenantErasureCompleted}, func(meta events.EnvelopeMetadata) error {
		if meta.Type == AuditTenantErasureRequested {
			request = meta
		} else {
			completion = meta
		}
		return nil
	}); err != nil || request.DeclaredKeyID == "" || completion.DeclaredKeyID != "" || completion.Sequence <= request.Sequence {
		t.Fatalf("expected encrypted request followed by an independent public confirmation: %v", err)
	}
	for deadline := time.Now().Add(30 * time.Second); ; {
		if err := srv.Drain(ctx); err != nil {
			t.Fatal(err)
		}
		original, found, err := d.Log.EventAtSequence(ctx, request.Sequence)
		if err != nil || !found {
			t.Fatalf("read original request: found=%t err=%v", found, err)
		}
		if original.SensitiveErased && original.Actor == nil && original.Data == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the bounded worker did not destroy the customer's event key")
		}
		time.Sleep(100 * time.Millisecond)
	}
	retained, found, err := d.Log.EventAtSequence(ctx, completion.Sequence)
	if err != nil || !found {
		t.Fatalf("read preserved confirmation: found=%t err=%v", found, err)
	}
	positions, requestID, err := eventprivacy.ParseOffboardConfirmation(retained)
	if err != nil || requestID != request.ID || positions.RequestSequence != request.Sequence {
		t.Fatalf("receipt no longer binds the erased request: %v", err)
	}
	// A readable receipt provides evidence, never a new append grant.
	copy := retained
	copy.Sequence = 0
	if _, err := d.Log.Append(ctx, copy); !errors.Is(err, eventprivacy.ErrSource) {
		t.Fatalf("resubmitted public receipt without a core grant: %v", err)
	}
	life, err := (eventprivacy.SourcePolicy{Log: d.Log, Trust: d.AuditSigningKey.JWKS()}).LatestLifetime(ctx, id)
	if err != nil || life.Completion == nil || life.Offboard == nil {
		t.Fatalf("cannot verify the destruction completion in customer history: %v", err)
	}
	claims, err := eventprotect.VerifyDestructionReceipt(d.AuditSigningKey.JWKS(), life.Completion.JWS)
	if err != nil || claims.Request.Ref.ID != request.DeclaredKeyID || claims.Request.OffboardSequence != positions.OffboardSequence ||
		claims.RemovedAt.Before(life.Offboard.Time.Add(source.AuditRetentionFloor)) {
		t.Fatalf("signed destruction did not respect the customer key, deletion or retention floor: %v", err)
	}
	activity, err := NewEventLogActivitySource(d.Log).ProviderActivity(ctx)
	if err != nil {
		t.Fatalf("destroyed customer evidence blocked Provider activity: %v", err)
	}
	found = false
	for _, item := range activity {
		if item.EventID == completion.ID {
			found = item.OperatorID == "" && item.OperatorEmail == "" && item.OffboardState == "completed" && item.RequestEventID == request.ID
		}
	}
	if !found {
		t.Fatal("erased operator details or lost source reference in retained completion activity")
	}
	neighbor := Tenant{ID: CustomerID("preserved-neighbor"), Slug: "preserved-neighbor", Name: "Unrelated neighbor", Status: TenantActive, CreatedAt: now, UpdatedAt: now}
	if _, err := sink.Append(ctx, "provision-neighbor", AuditTenantProvisioned, neighbor.ID, AuthorityEvent{Tenant: &neighbor, EffectiveAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := p.recoverOrdered(ctx, d.Log); err != nil {
		t.Fatalf("recover Provider authority after customer key destruction: %v", err)
	}
	if _, err := NewPGStore(st).Tenant(ctx, id); !errors.Is(err, ErrNotFound) {
		t.Fatalf("recovered Provider authority restored a deleted customer: %v", err)
	}
	if got, err := NewPGStore(st).Tenant(ctx, neighbor.ID); err != nil || got.Status != TenantActive || got.Name != neighbor.Name {
		t.Fatalf("unrelated customer after verified replay: %+v, %v", got, err)
	}
}
