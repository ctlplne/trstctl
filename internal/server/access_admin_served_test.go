// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/auth"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/profile"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/secrettext"
	"trstctl.com/trstctl/internal/store"
)

// JOURNEY-003 acceptance: the governed request/approve journey requires a
// distinct approver principal, and the product now serves the admin path to
// create and retire that principal. This drives the running server over bearer
// API-token auth: bootstrap credentials are test-seeded for the administrator
// and two newly onboarded members; those members self-mint attenuated tokens
// through the served API. Member onboarding, approval, and offboarding also
// run through /api/v1/access/*.
func TestServedAccessAdminOnboardsAndOffboardsDistinctApprover(t *testing.T) {
	if testing.Short() {
		t.Skip("starts an embedded PostgreSQL; skipped in -short")
	}
	ctx := context.Background()
	const tenantID = "11111111-1111-1111-1111-111111111111"

	st := newServerTestStore(t)
	deps := openServedTestSource(t, st)
	log := deps.Log
	registerServerTestTenant(t, st, log, tenantID, "acme")
	storeServerTestProfile(t, st, tenantID, "tls-server", profile.CertificateProfile{
		Name: "tls-server", AllowedEKUs: []string{"serverAuth"},
		MaxValidity: profile.Duration(365 * 24 * time.Hour), AllowedProtocols: []string{"api"},
	})
	owner, err := st.CreateOwner(ctx, store.Owner{TenantID: tenantID, Kind: store.OwnerWorkload, Name: "payments"})
	if err != nil {
		t.Fatalf("seed owner: %v", err)
	}
	adminScopes := []string{
		string(authz.AccessRead), string(authz.AccessWrite),
		string(authz.AccessRoleAssign),
		string(authz.IdentitiesRead), string(authz.IdentitiesWrite),
		string(authz.CertsRequest), string(authz.CertsIssue),
	}
	// This bootstrap principal onboards operator and RA roles. It must hold
	// every permission in those roles before it can grant them (CR-023).
	for _, roleName := range []string{"operator", "ra-officer"} {
		for _, p := range authz.BuiltinRoles()[roleName].Permissions {
			adminScopes = append(adminScopes, string(p))
		}
	}
	adminToken := seedServedAPIToken(t, ctx, st, tenantID, "platform-admin", adminScopes)

	deps.DefaultProfile = "tls-server"
	deps.EnablePolicyGate = true
	deps.RequireApproval = true
	deps.APIOptions = []api.Option{api.WithAuth(api.AuthConfig{
		OIDCEnabled: true, TenantClaim: "org", GroupsClaim: "groups",
		DefaultRoles: []string{"viewer"},
		TenantMappings: []api.AuthTenantMapping{{
			Group: "pki-approvers", TenantID: tenantID, Roles: []string{"operator"},
		}},
	})}
	srv, err := Build(ctx, deps)
	if err != nil {
		t.Fatalf("build server: %v", err)
	}
	defer func() { _ = srv.Shutdown(context.Background()) }()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	rolesCode, rolesBody := doBearer(t, ts, http.MethodGet, "/api/v1/access/roles", adminToken, "", nil)
	if rolesCode != http.StatusOK || !bytes.Contains(rolesBody, []byte(`"name":"operator"`)) || !bytes.Contains(rolesBody, []byte(`"certs:issue"`)) {
		t.Fatalf("role catalog = %d body=%s; want operator role with certs:issue", rolesCode, rolesBody)
	}
	oidcCode, oidcBody := doBearer(t, ts, http.MethodGet, "/api/v1/access/oidc-mapping", adminToken, "", nil)
	if oidcCode != http.StatusOK || !bytes.Contains(oidcBody, []byte(`"groups_claim":"groups"`)) || !bytes.Contains(oidcBody, []byte(`"group":"pki-approvers"`)) {
		t.Fatalf("OIDC mapping status = %d body=%s; want served group mapping", oidcCode, oidcBody)
	}

	code, body := doBearer(t, ts, http.MethodPut, "/api/v1/access/roles/requester-token-writer", adminToken,
		"requester-token-writer", map[string]any{"permissions": []string{"access:write", "identities:write"}})
	if code != http.StatusOK {
		t.Fatalf("create requester token role = %d body=%s", code, body)
	}
	assertRoleHolders(t, ts, adminToken, "requester-token-writer", 0)
	upsertMember(t, ts, adminToken, "requester", []string{"ra-officer", "requester-token-writer"})
	assertRoleHolders(t, ts, adminToken, "requester-token-writer", 1)
	assertAccessMemberEvidenceOrderAUD68(t, ctx, log, tenantID, "requester")
	requesterBootstrap := seedServedAPIToken(t, ctx, st, tenantID, "requester", []string{string(authz.AccessWrite), string(authz.IdentitiesWrite), string(authz.CertsRequest)})
	// From the first person on who can decide access changes, the grant of a role that
	// decides needs the two approvals of this deployment.
	otherAdministrator := seedServedAPIToken(t, ctx, st, tenantID, "access-administrator", []string{string(authz.AccessWrite)})
	for _, subject := range []string{"issuer", "approver-one", "approver-two"} {
		grantWithSecondPerson(t, ts, adminToken, subject, "operator", requesterBootstrap, otherAdministrator)
	}
	issuerBootstrap := seedServedAPIToken(t, ctx, st, tenantID, "issuer", []string{string(authz.AccessWrite), string(authz.IdentitiesWrite), string(authz.CertsIssue), string(authz.CertsRequest)})
	requesterToken := createServedToken(t, ts, requesterBootstrap, "requester", []string{string(authz.IdentitiesWrite), string(authz.CertsRequest)})
	issuerToken := createServedToken(t, ts, issuerBootstrap, "issuer", []string{string(authz.IdentitiesWrite), string(authz.CertsIssue), string(authz.CertsRequest)})
	// Approvers approve with their own credentials (F262): here tokens issued in
	// deployment custody. A token the admin mints for an approver still works for
	// the approver's other tasks but can never cast the approver's vote.
	approverOneToken := seedServedAPIToken(t, ctx, st, tenantID, "approver-one", []string{string(authz.CertsIssue)})
	approverTwoToken := seedServedAPIToken(t, ctx, st, tenantID, "approver-two", []string{string(authz.CertsIssue)})
	adminMintedForApprover := seedHistoricalDelegatedToken(t, srv.orch, tenantID, "platform-admin", "approver-two", []string{string(authz.CertsIssue)})

	identID := createIdentityWithToken(t, ts, requesterToken, owner.ID)
	if code, body := transitionIdentityWithToken(t, ts, issuerToken, identID, "issued", "issuer-first-attempt"); code != http.StatusForbidden {
		t.Fatalf("issue before distinct approvals = %d, want 403; body=%s", code, body)
	}
	approval := approvalForIdentityWithToken(t, ts, approverOneToken, identID, "issue")
	if code, body := approveIdentityWithToken(t, ts, adminMintedForApprover, identID, "approve-admin-minted", approval); code != http.StatusForbidden {
		t.Fatalf("approval with an admin-minted approver token = %d, want 403 (F262); body=%s", code, body)
	}
	if code, body := approveIdentityWithToken(t, ts, approverOneToken, identID, "approve-one", approval); code != http.StatusOK {
		t.Fatalf("first distinct approval = %d, want 200; body=%s", code, body)
	}
	if code, body := approveIdentityWithToken(t, ts, approverTwoToken, identID, "approve-two", approval); code != http.StatusOK {
		t.Fatalf("second distinct approval = %d, want 200; body=%s", code, body)
	}
	if code, body := transitionIdentityWithToken(t, ts, issuerToken, identID, "issued", "issuer-first-attempt"); code != http.StatusOK {
		t.Fatalf("issue after distinct approvals = %d, want 200; body=%s", code, body)
	}

	code, offboardBody := doBearer(t, ts, http.MethodPost, "/api/v1/access/members/approver-one/offboard", adminToken, "offboard-approver-one", map[string]string{"reason": "left pki team"})
	if code != http.StatusOK || !bytes.Contains(offboardBody, []byte(`"revoked_token_count":1`)) {
		t.Fatalf("offboard approver = %d body=%s; want one revoked token", code, offboardBody)
	}
	code, revokedBody := doBearer(t, ts, http.MethodGet, "/api/v1/access/roles", approverOneToken, "", nil)
	if code != http.StatusUnauthorized {
		t.Fatalf("revoked approver token role read = %d, want 401; body=%s", code, revokedBody)
	}
	code, listed := doBearer(t, ts, http.MethodGet, "/api/v1/access/api-tokens?subject=approver-one&include_revoked=true", adminToken, "", nil)
	if code != http.StatusOK || !bytes.Contains(listed, []byte(`"revoked_at"`)) {
		t.Fatalf("revoked token metadata = %d body=%s; want revoked_at evidence", code, listed)
	}

	var sawOffboard bool
	if err := log.Replay(ctx, 0, func(ev events.Event) error {
		if ev.Type == projections.EventTenantMemberOffboarded && ev.TenantID == tenantID && bytes.Contains(ev.Data, []byte(`"subject":"approver-one"`)) {
			sawOffboard = true
		}
		return nil
	}); err != nil {
		t.Fatalf("replay event log: %v", err)
	}
	if !sawOffboard {
		t.Fatal("tenant.member.offboarded event for approver-one was not recorded")
	}
}

// The console says how many people a change of a custom role reaches, from this count.
func assertRoleHolders(t *testing.T, ts *httptest.Server, token, name string, want int) {
	t.Helper()
	code, body := doBearer(t, ts, http.MethodGet, "/api/v1/access/roles", token, "", nil)
	var listed struct {
		Items []struct {
			Name    string `json:"name"`
			Holders *int   `json:"holders"`
		} `json:"items"`
	}
	if code != http.StatusOK || json.Unmarshal(body, &listed) != nil {
		t.Fatalf("role catalog = %d body=%s", code, body)
	}
	for _, role := range listed.Items {
		if role.Name != name {
			continue
		}
		if role.Holders == nil || *role.Holders != want {
			t.Fatalf("role %s holders = %v, want %d; body=%s", name, role.Holders, want, body)
		}
		return
	}
	t.Fatalf("role %s is not listed: %s", name, body)
}

func assertAccessMemberEvidenceOrderAUD68(
	t *testing.T,
	ctx context.Context,
	log *events.Log,
	tenantID, subject string,
) {
	t.Helper()
	decisionSequence := uint64(0)
	memberSequence := uint64(0)
	if err := log.Replay(ctx, 0, func(event events.Event) error {
		if event.TenantID != tenantID {
			return nil
		}
		switch event.Type {
		case orchestrator.EventAuthzDecision:
			var payload orchestrator.AuthzDecision
			if err := json.Unmarshal(event.Data, &payload); err != nil {
				return err
			}
			if payload.Target == subject {
				decisionSequence = event.Sequence
			}
		case projections.EventTenantMemberUpserted:
			var payload projections.TenantMemberUpserted
			if err := json.Unmarshal(event.Data, &payload); err != nil {
				return err
			}
			if payload.Subject == subject {
				memberSequence = event.Sequence
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("replay access-member evidence: %v", err)
	}
	if decisionSequence == 0 || memberSequence == 0 || decisionSequence >= memberSequence {
		t.Fatalf(
			"access-member evidence sequence: authz=%d member=%d, want retained decision before member",
			decisionSequence, memberSequence,
		)
	}
}

// seedServedAPIToken seeds the access key that a person made for themselves.
func seedServedAPIToken(t *testing.T, ctx context.Context, st *store.Store, tenantID, subject string, scopes []string) string {
	t.Helper()
	return seedTokenRecord(t, ctx, st, store.APITokenRecord{TenantID: tenantID, Subject: subject, MintedBy: subject, Scopes: scopes})
}

func seedTokenRecord(t *testing.T, ctx context.Context, st *store.Store, record store.APITokenRecord) string {
	t.Helper()
	raw, hash, err := auth.GenerateAPIToken()
	if err != nil {
		t.Fatalf("generate API token: %v", err)
	}
	record.TokenHash = hash
	if _, err := st.CreateAPIToken(ctx, record); err != nil {
		t.Fatalf("seed API token: %v", err)
	}
	token := secrettext.String(raw)
	secret.Wipe(raw)
	return token
}

// seedHistoricalDelegatedToken preserves F262's approval-refusal proof after
// CR-020 closes cross-subject API minting. The retained event still carries the
// authenticated minter, so the real projector and bearer lookup exercise the
// historical delegated-token path.
func seedHistoricalDelegatedToken(t *testing.T, orch *orchestrator.Orchestrator, tenantID, minter, subject string, scopes []string) string {
	t.Helper()
	ctx := events.ContextWithActor(context.Background(), events.Actor{Subject: minter})
	_, raw, err := orch.CreateAPIToken(ctx, tenantID, subject, scopes, nil)
	if err != nil {
		t.Fatalf("project historical delegated token: %v", err)
	}
	token := secrettext.String(raw)
	secret.Wipe(raw)
	return token
}

func upsertMember(t *testing.T, ts *httptest.Server, adminToken, subject string, roles []string) {
	t.Helper()
	code, body := doBearer(t, ts, http.MethodPut, "/api/v1/access/members/"+subject, adminToken, "member-"+subject, map[string]any{
		"display_name": subject, "roles": roles, "source": "manual",
	})
	if code != http.StatusOK {
		t.Fatalf("upsert member %s = %d, want 200; body=%s", subject, code, body)
	}
}

// grantWithSecondPerson gives a role that decides requests: somebody else approves the grant.
func grantWithSecondPerson(t *testing.T, ts *httptest.Server, adminToken, subject, role string, approvers ...string) {
	t.Helper()
	afterASecondPerson(t, ts, func() (int, []byte) {
		return doBearer(t, ts, http.MethodPut, "/api/v1/access/members/"+subject, adminToken, "member-"+subject, map[string]any{
			"display_name": subject, "roles": []string{role}, "source": "manual", "reason": "joins the PKI team",
		})
	}, approvers...)
}

func createServedToken(t *testing.T, ts *httptest.Server, adminToken, subject string, scopes []string) string {
	t.Helper()
	code, body := doBearer(t, ts, http.MethodPost, "/api/v1/access/api-tokens", adminToken, "token-"+subject, map[string]any{
		"subject": subject, "scopes": scopes,
	})
	if code != http.StatusCreated {
		t.Fatalf("create token for %s = %d, want 201; body=%s", subject, code, body)
	}
	var got struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(body, &got); err != nil || !strings.HasPrefix(got.Token, auth.TokenPrefix) {
		t.Fatalf("decode created token for %s: token=%q err=%v body=%s", subject, got.Token, err, body)
	}
	return got.Token
}

func createIdentityWithToken(t *testing.T, ts *httptest.Server, token, ownerID string) string {
	t.Helper()
	code, body := doBearer(t, ts, http.MethodPost, "/api/v1/identities", token, "identity-requester", map[string]any{
		"kind": "x509_certificate", "name": "svc.example.test", "owner_id": ownerID,
	})
	if code != http.StatusCreated {
		t.Fatalf("create identity as requester = %d, want 201; body=%s", code, body)
	}
	var got struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body, &got); err != nil || got.ID == "" {
		t.Fatalf("decode identity id: %v body=%s", err, body)
	}
	return got.ID
}

func transitionIdentityWithToken(t *testing.T, ts *httptest.Server, token, identityID, to, idem string) (int, []byte) {
	t.Helper()
	return doBearer(t, ts, http.MethodPost, "/api/v1/identities/"+identityID+"/transitions", token, idem, map[string]string{"to": to, "reason": "journey acceptance"})
}

type servedApprovalRef struct {
	ID           string `json:"id"`
	IntentDigest string `json:"intent_digest"`
	ResourceID   string `json:"resource_id"`
	Action       string `json:"action"`
}

func approvalForIdentityWithToken(t *testing.T, ts *httptest.Server, token, identityID, action string) servedApprovalRef {
	t.Helper()
	code, body := doBearer(t, ts, http.MethodGet, "/api/v1/approval-requests?status=pending", token, "", nil)
	if code != http.StatusOK {
		t.Fatalf("list genuine approval queue = %d, want 200; body=%s", code, body)
	}
	var queue struct {
		Items []servedApprovalRef `json:"items"`
	}
	if err := json.Unmarshal(body, &queue); err != nil {
		t.Fatalf("decode genuine approval queue: %v; body=%s", err, body)
	}
	for _, item := range queue.Items {
		if item.ResourceID == identityID && item.Action == action {
			return item
		}
	}
	t.Fatalf("genuine approval queue omitted %s/%s: %+v", identityID, action, queue.Items)
	return servedApprovalRef{}
}

func approveIdentityWithToken(t *testing.T, ts *httptest.Server, token, identityID, idem string, approval servedApprovalRef) (int, []byte) {
	t.Helper()
	return doBearer(t, ts, http.MethodPost, "/api/v1/identities/"+identityID+"/approvals", token, idem, map[string]string{
		"action": "issue", "request_id": approval.ID, "intent_digest": approval.IntentDigest,
	})
}

func doBearer(t *testing.T, ts *httptest.Server, method, path, token, idem string, body any) (int, []byte) {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, ts.URL+path, rdr) // #nosec G704 -- the harness's own loopback httptest server; the test chooses the path (CWE-918)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if idem != "" {
		req.Header.Set("Idempotency-Key", idem)
	}
	resp, err := ts.Client().Do(req) // #nosec G704 -- the harness's own loopback httptest server; the test chooses the path (CWE-918)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}
