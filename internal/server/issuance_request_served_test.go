// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/ca/digicert"
	"trstctl.com/trstctl/internal/ca/digicert/digicertfake"
	"trstctl.com/trstctl/internal/config"
	trstcrypto "trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/issuancerequest"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// I3 through the running binary.
//
// The lifecycle rules are unit-tested as pure functions, which proves the rules
// and proves nothing about whether a request can reach them. This drives the
// whole thing over HTTP against the assembled server.

type servedRequest struct {
	ID                  string `json:"id"`
	IdentityID          string `json:"identity_id"`
	Status              string `json:"status"`
	Requester           string `json:"requester"`
	DecidedBy           string `json:"decided_by"`
	DecisionReason      string `json:"decision_reason"`
	IssuedBy            string `json:"issued_by"`
	IssuedAt            string `json:"issued_at"`
	ExpiresAt           string `json:"expires_at"`
	RequestedTTLSeconds int64  `json:"requested_ttl_seconds"`
	CSRIdentifiers      *struct {
		KeyBits      int      `json:"key_bits"`
		KeyAlgorithm string   `json:"key_algorithm"`
		CommonName   string   `json:"common_name"`
		DNSNames     []string `json:"dns_names"`
		IPAddresses  []string `json:"ip_addresses"`
		SPKISHA256   string   `json:"spki_sha256"`
		CSRSHA256    string   `json:"csr_sha256"`
	} `json:"csr_identifiers"`
}

func openRequest(t *testing.T, h *servedHarness, tok, key, subject string) servedRequest {
	t.Helper()
	ownerAdmin := seedScopedTokenSubject(t, h.store, h.tenant, "owner-admin:"+key, string(authz.OwnersWrite))
	ownerID := servedCreateID(t, h, ownerAdmin, key+"-owner", "/api/v1/owners", map[string]any{
		"kind": "workload", "name": key + "-owner",
	})
	status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/issuance-requests", tok, key, map[string]any{
		"subject":       subject,
		"owner_id":      ownerID,
		"justification": "renewing the payments gateway leaf",
	})
	if status != http.StatusCreated {
		t.Fatalf("open request: status %d body %s", status, body)
	}
	var out servedRequest
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// A requester must not be able to approve their own request over HTTP. The unit
// test proves CanDecide refuses; this proves the served path actually calls it.
func TestServedRequesterCannotApproveTheirOwnRequest(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	tok := seedScopedTokenSubject(t, h.store, h.tenant, "alice@example.com", "certs:request", "certs:issue")
	req := openRequest(t, h, tok, "i3-self-approve", "payments.example.com")
	if req.Requester != "alice@example.com" {
		t.Fatalf("requester = %q, want the authenticated principal", req.Requester)
	}

	status, body := secretsReqKey(t, h, http.MethodPost,
		"/api/v1/issuance-requests/"+req.ID+"/approve", tok, "i3-self-approve-2", nil)
	if status == http.StatusOK {
		t.Fatalf("alice approved her own request (status %d, body %s).\n\n"+
			"That is a bypass of dual control that leaves an approval record looking legitimate: "+
			"the row says somebody approved it, and that somebody is the person who asked.",
			status, body)
	}
}

func TestServedIssuanceRequestExactReadRequiresTenantAndCertsRead(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	requester := seedScopedTokenSubject(t, h.store, h.tenant, "requester@example.test", string(authz.CertsRequest))
	reader := seedScopedTokenSubject(t, h.store, h.tenant, "reader@example.test", string(authz.CertsRead))
	opened := openRequest(t, h, requester, "i3-exact-read", "exact-read.example.test")
	path := "/api/v1/issuance-requests/" + opened.ID

	status, body := secretsReq(t, h, http.MethodGet, path, reader, nil)
	if status != http.StatusOK {
		t.Fatalf("exact request read: status %d body %s", status, body)
	}
	var got servedRequest
	if err := json.Unmarshal(body, &got); err != nil || got.ID != opened.ID || got.Status != issuancerequest.StateRequested {
		t.Fatalf("exact request read returned %+v: %v", got, err)
	}
	for _, test := range []struct {
		name  string
		token string
		path  string
		want  int
	}{
		{name: "missing permission", token: requester, path: path, want: http.StatusForbidden},
		{name: "unknown request", token: reader, path: "/api/v1/issuance-requests/22222222-2222-4222-8222-222222222223", want: http.StatusNotFound},
	} {
		t.Run(test.name, func(t *testing.T) {
			status, body := secretsReq(t, h, http.MethodGet, test.path, test.token, nil)
			if status != test.want {
				t.Fatalf("status %d body %s, want %d", status, body, test.want)
			}
		})
	}
	const neighbor = "22222222-2222-4222-8222-222222222224"
	registerServedTenantID(t, h, neighbor, "Other exact-read tenant")
	neighborReader := seedScopedToken(t, h.store, neighbor, string(authz.CertsRead))
	status, body = secretsReq(t, h, http.MethodGet, path, neighborReader, nil)
	if status != http.StatusNotFound {
		t.Fatalf("neighbor read status %d body %s, want 404", status, body)
	}
}

// A denial must carry a reason, and must be final.
func TestServedDenialCarriesAReasonAndIsFinal(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	alice := seedScopedTokenSubject(t, h.store, h.tenant, "alice@example.com", "certs:request")
	bob := seedScopedTokenSubject(t, h.store, h.tenant, "bob@example.com", "certs:request", "certs:issue")
	req := openRequest(t, h, alice, "i3-deny", "api.example.com")

	// No reason: refused.
	status, _ := secretsReqKey(t, h, http.MethodPost,
		"/api/v1/issuance-requests/"+req.ID+"/deny", bob, "i3-deny-noreason", map[string]any{})
	if status == http.StatusOK {
		t.Fatal("a denial with no reason was accepted. The requester learns only that somebody " +
			"said no, and simply asks again")
	}

	status, body := secretsReqKey(t, h, http.MethodPost,
		"/api/v1/issuance-requests/"+req.ID+"/deny", bob, "i3-deny-ok", map[string]any{
			"reason": "this hostname is already covered by the wildcard",
		})
	if status != http.StatusOK {
		t.Fatalf("deny: status %d body %s", status, body)
	}
	var denied servedRequest
	if err := json.Unmarshal(body, &denied); err != nil {
		t.Fatal(err)
	}
	if denied.Status != issuancerequest.StateDenied || denied.DecidedBy != "bob@example.com" {
		t.Fatalf("denied request = %+v", denied)
	}

	// A second reviewer must not be able to overturn it.
	status, body = secretsReqKey(t, h, http.MethodPost,
		"/api/v1/issuance-requests/"+req.ID+"/approve", bob, "i3-deny-overturn", nil)
	if status == http.StatusOK {
		t.Fatalf("a denied request was approved (body %s).\n\n"+
			"A closed request that can be re-decided lets a second reviewer overturn the first "+
			"without either of them knowing, and the audit trail shows both with nothing saying "+
			"which one governs.", body)
	}
}

// Only the requester may withdraw. Somebody else closing it is a denial and has
// to be recorded as one, with a reason.
func TestServedOnlyTheRequesterCanCancel(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	alice := seedScopedTokenSubject(t, h.store, h.tenant, "alice@example.com", "certs:request")
	bob := seedScopedTokenSubject(t, h.store, h.tenant, "bob@example.com", "certs:request", "certs:issue")
	req := openRequest(t, h, alice, "i3-cancel", "cancel.example.com")

	status, rejected := secretsReqKey(t, h, http.MethodPost,
		"/api/v1/issuance-requests/"+req.ID+"/cancel", bob, "i3-cancel-bob", nil)
	if status != http.StatusForbidden {
		t.Fatalf("another principal cancelling a request returned %d, want an actionable 403 denial", status)
	}
	if !strings.Contains(string(rejected), "only the requester can withdraw") {
		t.Fatalf("wrong-requester denial omitted the required recovery guidance: %s", rejected)
	}
	beforeOwnCancel, err := h.store.GetIssuanceRequest(t.Context(), h.tenant, req.ID)
	if err != nil || beforeOwnCancel.Status != issuancerequest.StateRequested {
		t.Fatalf("rejected cancellation changed request state: status=%q err=%v", beforeOwnCancel.Status, err)
	}
	status, body := secretsReqKey(t, h, http.MethodPost,
		"/api/v1/issuance-requests/"+req.ID+"/cancel", alice, "i3-cancel-alice", nil)
	if status != http.StatusOK {
		t.Fatalf("alice could not withdraw her own request: %d %s", status, body)
	}
}

// The expiry sweep must close overdue requests with NO decider.
func TestServedExpirySweepClosesWithoutAttributingADecision(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	alice := seedScopedTokenSubject(t, h.store, h.tenant, "alice@example.com", "certs:request")
	req := openRequest(t, h, alice, "i3-expiry", "expiring.example.com")

	// Backdate it past due. The sweep's own clock decides; this is the only way
	// to test it without waiting seven days.
	if _, err := h.store.SystemPool().Exec(t.Context(),
		`UPDATE issuance_requests SET expires_at = $2 WHERE id = $1`,
		req.ID, time.Now().UTC().Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	n, err := h.srv.RunIssuanceRequestExpiryOnce(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("expired %d requests, want 1. Without the sweep a request nobody decided sits in "+
			"the queue forever and the queue's size stops meaning anything", n)
	}
	stored, err := h.store.GetIssuanceRequest(t.Context(), h.tenant, req.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Status != issuancerequest.StateExpired {
		t.Fatalf("status = %q, want expired", stored.Status)
	}
	if stored.DecidedBy != "" {
		t.Fatalf("expiry was attributed to %q. Nobody decided it — time ran out — and stamping a "+
			"person on it puts a decision in the audit trail that no human ever made", stored.DecidedBy)
	}
}

// The list surface must serve closed requests too: an auditor asking what was
// DENIED needs them as much as the queue needs the pending ones.
func TestServedListIncludesClosedRequestsAndCountsOpenSeparately(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	alice := seedScopedTokenSubject(t, h.store, h.tenant, "alice@example.com", "certs:request", "certs:read")
	bob := seedScopedTokenSubject(t, h.store, h.tenant, "bob@example.com", "certs:request", "certs:issue")
	open := openRequest(t, h, alice, "i3-list-open", "open.example.com")
	closed := openRequest(t, h, alice, "i3-list-closed", "closed.example.com")
	_ = open
	if status, body := secretsReqKey(t, h, http.MethodPost,
		"/api/v1/issuance-requests/"+closed.ID+"/deny", bob, "i3-list-deny", map[string]any{
			"reason": "duplicate",
		}); status != http.StatusOK {
		t.Fatalf("deny: %d %s", status, body)
	}

	status, body := secretsReq(t, h, http.MethodGet, "/api/v1/issuance-requests", alice, nil)
	if status != http.StatusOK {
		t.Fatalf("list: %d %s", status, body)
	}
	var list struct {
		Items []servedRequest `json:"items"`
		Open  int             `json:"open"`
	}
	if err := json.Unmarshal(body, &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Items) != 2 {
		t.Fatalf("list returned %d items, want both. A list that hides closed requests cannot "+
			"answer what was denied", len(list.Items))
	}
	if list.Open != 1 {
		t.Fatalf("open = %d, want 1. One total cannot say whether a queue needs attention or is "+
			"merely long with history", list.Open)
	}
}

// A request preview is a question, not a mutation. It must run the same
// tenant-scoped owner/profile/CSR admission rule as the later POST while
// proving that asking the question created no event, projection, idempotency
// receipt, outbox intent, identity, or certificate.
func TestServedIssuanceRequestPreviewIsEffectFreeAndMatchesAdmission(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	admin := seedScopedTokenSubject(t, h.store, h.tenant, "preview-admin@example.test",
		string(authz.OwnersWrite), string(authz.ProfilesWrite))
	requester := seedScopedTokenSubject(t, h.store, h.tenant, "preview-requester@example.test",
		string(authz.CertsRequest), string(authz.CertsRead))
	ownerID := servedCreateID(t, h, admin, "preview-owner", "/api/v1/owners", map[string]any{
		"kind": "team", "name": "Payments platform",
	})
	if status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/profiles", admin,
		"preview-profile", map[string]any{
			"name": "service-mtls-30d",
			"spec": map[string]any{
				"subject":         map[string]any{"common_name": "preview.example.test"},
				"max_ttl_seconds": 2_592_000,
			},
		}); status != http.StatusCreated {
		t.Fatalf("create preview profile: status %d body %s", status, body)
	}

	input := map[string]any{
		"subject": "payments-api", "owner_id": ownerID,
		"profile": "service-mtls-30d", "justification": "staging mTLS", "origin": "console",
		"issuer": map[string]any{"source": "platform", "id": "trstctl-issuing-ca"},
	}
	eventHeadBefore, err := h.log.LastSequence(t.Context())
	if err != nil {
		t.Fatalf("event head before preview: %v", err)
	}
	var requestsBefore, identitiesBefore, certificatesBefore, outboxBefore, idempotencyBefore int
	if err := h.store.SystemPool().QueryRow(t.Context(), `
		SELECT
		  (SELECT count(*) FROM issuance_requests WHERE tenant_id = $1),
		  (SELECT count(*) FROM identities WHERE tenant_id = $1),
		  (SELECT count(*) FROM certificates WHERE tenant_id = $1),
		  (SELECT count(*) FROM outbox WHERE tenant_id = $1),
		  (SELECT count(*) FROM idempotency_keys WHERE tenant_id = $1)`, h.tenant).
		Scan(&requestsBefore, &identitiesBefore, &certificatesBefore, &outboxBefore, &idempotencyBefore); err != nil {
		t.Fatalf("count state before preview: %v", err)
	}

	status, body := secretsReq(t, h, http.MethodPost, "/api/v1/issuance-requests/preview", requester, input)
	if status != http.StatusOK {
		t.Fatalf("preview request: status %d body %s", status, body)
	}
	var preview struct {
		Ready          bool   `json:"ready"`
		Subject        string `json:"subject"`
		OwnerID        string `json:"owner_id"`
		OwnerName      string `json:"owner_name"`
		Profile        string `json:"profile"`
		ProfileName    string `json:"profile_name"`
		ProfileVersion int    `json:"profile_version"`
		Issuer         struct {
			Source string `json:"source"`
			ID     string `json:"id"`
		} `json:"issuer"`
		Requester              string   `json:"requester"`
		KeyOrigin              string   `json:"key_origin"`
		ApprovalPermission     string   `json:"approval_permission"`
		PreviewWrites          []string `json:"preview_writes"`
		PreviewExternalEffects []string `json:"preview_external_effects"`
		SubmissionEffects      []string `json:"submission_effects"`
		Blockers               []string `json:"blockers"`
	}
	if err := json.Unmarshal(body, &preview); err != nil {
		t.Fatalf("decode preview: %v body=%s", err, body)
	}
	if !preview.Ready || preview.Subject != "payments-api" || preview.OwnerID != ownerID ||
		preview.OwnerName != "Payments platform" || preview.Profile != "service-mtls-30d:1" ||
		preview.ProfileName != "service-mtls-30d" || preview.ProfileVersion != 1 ||
		preview.Issuer.Source != "platform" || preview.Issuer.ID != "trstctl-issuing-ca" ||
		preview.Requester != "preview-requester@example.test" ||
		preview.KeyOrigin != "deprecated_control_plane_generation" ||
		preview.ApprovalPermission != string(authz.CertsIssue) || len(preview.Blockers) != 0 ||
		len(preview.PreviewWrites) != 0 || len(preview.PreviewExternalEffects) != 0 ||
		len(preview.SubmissionEffects) < 3 {
		t.Fatalf("preview = %+v", preview)
	}

	eventHeadAfter, err := h.log.LastSequence(t.Context())
	if err != nil {
		t.Fatalf("event head after preview: %v", err)
	}
	var requestsAfter, identitiesAfter, certificatesAfter, outboxAfter, idempotencyAfter int
	if err := h.store.SystemPool().QueryRow(t.Context(), `
		SELECT
		  (SELECT count(*) FROM issuance_requests WHERE tenant_id = $1),
		  (SELECT count(*) FROM identities WHERE tenant_id = $1),
		  (SELECT count(*) FROM certificates WHERE tenant_id = $1),
		  (SELECT count(*) FROM outbox WHERE tenant_id = $1),
		  (SELECT count(*) FROM idempotency_keys WHERE tenant_id = $1)`, h.tenant).
		Scan(&requestsAfter, &identitiesAfter, &certificatesAfter, &outboxAfter, &idempotencyAfter); err != nil {
		t.Fatalf("count state after preview: %v", err)
	}
	if eventHeadAfter != eventHeadBefore || requestsAfter != requestsBefore || identitiesAfter != identitiesBefore ||
		certificatesAfter != certificatesBefore || outboxAfter != outboxBefore || idempotencyAfter != idempotencyBefore {
		t.Fatalf("preview mutated state: event=%d->%d requests=%d->%d identities=%d->%d certificates=%d->%d outbox=%d->%d idempotency=%d->%d",
			eventHeadBefore, eventHeadAfter, requestsBefore, requestsAfter, identitiesBefore, identitiesAfter,
			certificatesBefore, certificatesAfter, outboxBefore, outboxAfter, idempotencyBefore, idempotencyAfter)
	}

	status, body = secretsReqKey(t, h, http.MethodPost, "/api/v1/issuance-requests", requester,
		"preview-admission", input)
	if status != http.StatusCreated {
		t.Fatalf("create after green preview: status %d body %s", status, body)
	}
	var created struct {
		Subject string `json:"subject"`
		OwnerID string `json:"owner_id"`
		Profile string `json:"profile"`
		Issuer  struct {
			Source string `json:"source"`
			ID     string `json:"id"`
		} `json:"issuer"`
		Requester string `json:"requester"`
	}
	if err := json.Unmarshal(body, &created); err != nil {
		t.Fatalf("decode created request: %v body=%s", err, body)
	}
	if created.Subject != preview.Subject || created.OwnerID != preview.OwnerID ||
		created.Profile != preview.Profile || created.Requester != preview.Requester ||
		created.Issuer != preview.Issuer {
		t.Fatalf("admitted request = %+v, preview = %+v", created, preview)
	}

	status, body = secretsReqKey(t, h, http.MethodPost, "/api/v1/profiles", admin,
		"preview-name-profile", map[string]any{
			"name": "reviewed-names", "spec": map[string]any{
				"allowed_dns_suffixes": []string{".approved.example.test"},
			},
		})
	if status != http.StatusCreated {
		t.Fatalf("create reviewed-name profile: %d %s", status, body)
	}
	requestedName := "service.other.example.test"
	requestedKey, err := trstcrypto.GenerateHostSubjectKey(requestedName, []string{requestedName})
	if err != nil {
		t.Fatal(err)
	}
	defer requestedKey.Destroy()
	otherInput := map[string]any{
		"subject": "payments-api", "owner_id": ownerID, "profile": "reviewed-names:1",
		"csr_pem": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: requestedKey.CSRDER})),
		"issuer":  map[string]any{"source": "platform", "id": "trstctl-issuing-ca"},
	}
	status, body = secretsReq(t, h, http.MethodPost, "/api/v1/issuance-requests/preview", requester, otherInput)
	if status != http.StatusOK || !bytes.Contains(body, []byte(`"ready":false`)) {
		t.Fatalf("profile preview: status %d body %s", status, body)
	}
	beforeRejectedOpen, err := h.log.LastSequence(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	status, body = secretsReqKey(t, h, http.MethodPost, "/api/v1/issuance-requests", requester,
		"preview-name-admission", otherInput)
	if status != http.StatusUnprocessableEntity {
		t.Fatalf("profile admission: status %d body %s", status, body)
	}
	if afterRejectedOpen, err := h.log.LastSequence(t.Context()); err != nil || afterRejectedOpen != beforeRejectedOpen {
		t.Fatalf("profile admission advanced event head from %d to %d: %v", beforeRejectedOpen, afterRejectedOpen, err)
	}
}

// A request's selected CA must survive every durable boundary. A green preview
// alone proves nothing if approval or the signer worker later uses the default.
func TestServedIssuanceRequestPinsExternalCAThroughCompletion(t *testing.T) {
	dc, err := digicertfake.NewServer()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(dc.Close)
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.ExternalCAs = []ExternalCA{{
			ID: "request-external-ca", Type: "digicert", Name: "Request test DigiCert",
			CA: digicert.New("request-external-ca", dc.URL(), []byte(dc.APIKey()),
				digicert.WithHTTPClient(&http.Client{Timeout: 5 * time.Second})),
		}}
	})
	ownerID, _, issuer, opened, identityID := submitExternalSigningRequest(t, h)
	if err := h.srv.Drain(t.Context()); err != nil {
		t.Fatalf("drain selected CA issuance: %v", err)
	}
	certs, err := h.store.ListActiveIssuedCertificatesForIdentity(t.Context(), h.tenant, ownerID, "request-ca.payments.test")
	if err != nil || len(certs) != 1 || !strings.Contains(strings.ToLower(certs[0].Issuer), "digicert") {
		t.Fatalf("selected CA did not sign the leaf: certs=%+v err=%v", certs, err)
	}
	checkSigningPreview(t, h, issuer, identityID, "issued")
	status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/issuance-requests/"+opened.ID+"/complete",
		issuer, "issuance-request-complete-"+opened.ID, nil)
	if status != http.StatusOK || !jsonContains(t, body, `"status":"issued"`) ||
		!jsonContains(t, body, `"id":"request-external-ca"`) {
		t.Fatalf("selected CA completion: %d %s", status, body)
	}
}

func submitExternalSigningRequest(t *testing.T, h *servedHarness) (string, string, string, servedRequest, string) {
	t.Helper()
	admin := seedScopedTokenSubject(t, h.store, h.tenant, "request-ca-admin@example.test",
		string(authz.OwnersWrite), string(authz.ProfilesWrite))
	requester := seedScopedTokenSubject(t, h.store, h.tenant, "request-ca-user@example.test",
		string(authz.CertsRequest), string(authz.CertsRead))
	reviewer := seedScopedTokenSubject(t, h.store, h.tenant, "request-ca-reviewer@example.test", string(authz.CertsIssue))
	issuer := seedScopedTokenSubject(t, h.store, h.tenant, "request-ca-issuer@example.test",
		string(authz.IdentitiesWrite), string(authz.CertsIssue), string(authz.CertsRead))
	ownerID := servedCreateID(t, h, admin, "request-ca-owner", "/api/v1/owners", map[string]any{
		"kind": "workload", "name": "request-ca-owner",
	})
	status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/profiles", admin,
		"request-ca-profile", map[string]any{
			"name": "request-ca-profile",
			"spec": map[string]any{
				"subject":         map[string]any{"common_name": "request-ca.payments.test"},
				"max_ttl_seconds": 2_592_000,
			},
		})
	if status != http.StatusCreated {
		t.Fatalf("create request profile: %d %s", status, body)
	}
	hostKey, err := trstcrypto.GenerateHostSubjectKey("request-ca.payments.test", []string{"request-ca.payments.test"})
	if err != nil {
		t.Fatal(err)
	}
	defer hostKey.Destroy()
	csrPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: hostKey.CSRDER}))
	input := map[string]any{
		"subject": "request-ca.payments.test", "owner_id": ownerID,
		"profile": "request-ca-profile:1", "csr_pem": csrPEM,
		"issuer":        map[string]any{"source": "external", "id": "request-external-ca"},
		"justification": "prove exact request CA selection", "origin": "console",
	}
	status, body = secretsReq(t, h, http.MethodGet, "/api/v1/issuance-requests/issuers", requester, nil)
	if status != http.StatusOK || !jsonContains(t, body, "request-external-ca") {
		t.Fatalf("requester cannot see the configured CA choice: %d %s", status, body)
	}
	badInput := map[string]any{}
	for key, value := range input {
		badInput[key] = value
	}
	badInput["issuer"] = map[string]any{"source": "external", "id": "not-configured"}
	status, body = secretsReq(t, h, http.MethodPost, "/api/v1/issuance-requests/preview", requester, badInput)
	if status != http.StatusOK || !jsonContains(t, body, `"ready":false`) ||
		!jsonContains(t, body, "no CA was substituted") {
		t.Fatalf("unknown selected CA was not refused in preview: %d %s", status, body)
	}
	status, body = secretsReqKey(t, h, http.MethodPost, "/api/v1/issuance-requests", requester,
		"request-unknown-ca-open", badInput)
	if status != http.StatusUnprocessableEntity || !jsonContains(t, body, "no CA was substituted") {
		t.Fatalf("unknown selected CA was not refused at admission: %d %s", status, body)
	}
	status, body = secretsReq(t, h, http.MethodPost, "/api/v1/issuance-requests/preview", requester, input)
	if status != http.StatusOK || !jsonContains(t, body, `"ready":true`) || !jsonContains(t, body, `"id":"request-external-ca"`) {
		t.Fatalf("selected external CA preview: %d %s", status, body)
	}
	status, body = secretsReqKey(t, h, http.MethodPost, "/api/v1/issuance-requests", requester, "request-external-open", input)
	if status != http.StatusCreated || !jsonContains(t, body, `"id":"request-external-ca"`) {
		t.Fatalf("selected external CA admission: %d %s", status, body)
	}
	var opened servedRequest
	if err := json.Unmarshal(body, &opened); err != nil || opened.ID == "" {
		t.Fatalf("decode selected CA request: %v %s", err, body)
	}
	status, body = secretsReqKey(t, h, http.MethodPost, "/api/v1/issuance-requests/"+opened.ID+"/approve",
		reviewer, "request-external-approve", nil)
	if status != http.StatusOK {
		t.Fatalf("approve selected CA request: %d %s", status, body)
	}
	status, body = secretsReqKey(t, h, http.MethodPost, "/api/v1/issuance-requests/"+opened.ID+"/prepare",
		issuer, "request-external-prepare", nil)
	if status != http.StatusOK {
		t.Fatalf("prepare selected CA request: %d %s", status, body)
	}
	var prepared struct {
		Identity struct {
			ID         string          `json:"id"`
			Attributes json.RawMessage `json:"attributes"`
		} `json:"identity"`
		IssueIdempotencyKey string `json:"issue_idempotency_key"`
	}
	if err := json.Unmarshal(body, &prepared); err != nil || prepared.Identity.ID == "" ||
		prepared.IssueIdempotencyKey != orchestrator.IssuanceRequestIssueIdempotencyKey(opened.ID) ||
		!jsonContains(t, prepared.Identity.Attributes, `"issuing_authority_source":"external"`) ||
		!jsonContains(t, prepared.Identity.Attributes, `"issuing_authority_id":"request-external-ca"`) {
		t.Fatalf("prepared identity lost selected CA: %v %s", err, body)
	}
	status, body = secretsReqKey(t, h, http.MethodPost, "/api/v1/identities/"+prepared.Identity.ID+"/transitions",
		issuer, prepared.IssueIdempotencyKey, map[string]any{
			"to": "issued", "reason": "fulfill exact external CA request", "subject_csr_pem": csrPEM,
		})
	if status != http.StatusOK {
		t.Fatalf("issue selected CA request: %d %s", status, body)
	}

	return ownerID, requester, issuer, opened, prepared.Identity.ID
}

func TestServedIssuanceRequestPreviewNamesConfigurationBlockersWithoutTenantLeakage(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	const otherTenant = "22222222-2222-2222-2222-222222222222"
	registerServedTenantID(t, h, otherTenant, "Other operating tenant")
	otherOwnerID := createAUD78Owner(t, h, otherTenant, "Other tenant")
	requester := seedScopedTokenSubject(t, h.store, h.tenant, "preview-requester@example.test",
		string(authz.CertsRequest))

	preview := func(ownerID, profile string) (int, []byte) {
		t.Helper()
		return secretsReq(t, h, http.MethodPost, "/api/v1/issuance-requests/preview", requester, map[string]any{
			"subject": "payments-api", "owner_id": ownerID, "profile": profile,
		})
	}
	before, err := h.log.LastSequence(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	missingOwner := "33333333-3333-4333-8333-333333333333"
	otherStatus, otherBody := preview(otherOwnerID, "missing-profile:1")
	missingStatus, missingBody := preview(missingOwner, "missing-profile:1")
	if otherStatus != http.StatusOK || missingStatus != http.StatusOK {
		t.Fatalf("blocked previews = other %d %s; missing %d %s", otherStatus, otherBody, missingStatus, missingBody)
	}
	var other, missing struct {
		Ready    bool     `json:"ready"`
		Blockers []string `json:"blockers"`
	}
	if err := json.Unmarshal(otherBody, &other); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(missingBody, &missing); err != nil {
		t.Fatal(err)
	}
	if other.Ready || missing.Ready || len(other.Blockers) != 2 || len(missing.Blockers) != 2 ||
		other.Blockers[0] != missing.Blockers[0] || other.Blockers[1] != missing.Blockers[1] {
		t.Fatalf("tenant-safe blockers differ: other=%+v missing=%+v", other, missing)
	}

	status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/issuance-requests", requester,
		"blocked-preview-admission", map[string]any{
			"subject": "payments-api", "owner_id": otherOwnerID, "profile": "missing-profile:1",
		})
	if status != http.StatusUnprocessableEntity {
		t.Fatalf("blocked admission: status %d body %s", status, body)
	}
	if head, err := h.log.LastSequence(t.Context()); err != nil || head != before {
		// Both tenants and the foreign owner already exist. Neither preview
		// nor refused admission may append an event in either tenant.
		t.Fatalf("blocked admission changed event head: head=%d err=%v", head, err)
	}
}

// An approved first-class request must be able to reach a real certificate.
// Approval is deliberately not issuance, but a lifecycle with no served bridge
// from approved to signer-backed identity leaves honest requests wedged forever.
// This drives the complete public path and proves the bridge reuses the normal
// identity mutation gate, requester-held CSR, outbox, signer, and inventory.
func TestServedApprovedIssuanceRequestCanBePreparedIssuedAndCompleted(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	admin := seedScopedTokenSubject(t, h.store, h.tenant, "request-admin@example.test",
		string(authz.OwnersWrite), string(authz.ProfilesWrite))
	requester := seedScopedTokenSubject(t, h.store, h.tenant, "requester@example.test",
		string(authz.CertsRequest), string(authz.CertsRead))
	reviewer := seedScopedTokenSubject(t, h.store, h.tenant, "reviewer@example.test",
		string(authz.CertsIssue), string(authz.CertsRead))
	issuer := seedScopedTokenSubject(t, h.store, h.tenant, "issuer@example.test",
		string(authz.IdentitiesWrite), string(authz.IdentitiesRead),
		string(authz.CertsIssue), string(authz.CertsRead), string(authz.CertsWrite))

	ownerID := servedCreateID(t, h, admin, "i3-fulfill-owner", "/api/v1/owners", map[string]any{
		"kind": "workload", "name": "payments-platform",
	})
	status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/profiles", admin,
		"i3-fulfill-profile", map[string]any{
			"name": "service-mtls-30d",
			"spec": map[string]any{
				"subject":         map[string]any{"common_name": "qa-design-partner-mtls"},
				"max_ttl_seconds": 2_592_000,
			},
		})
	if status != http.StatusCreated {
		t.Fatalf("create request profile: status %d body %s", status, body)
	}

	// The request subject is a friendly work-item label. A requester-held CSR is
	// allowed to carry the real X.509 name, and completion must not confuse the
	// two different concepts when locating signer evidence.
	csrName := "qa-design-partner.demo.trstctl.local"
	hostKey, err := trstcrypto.GenerateHostSubjectKey(csrName, []string{csrName})
	if err != nil {
		t.Fatalf("generate requester-held CSR: %v", err)
	}
	defer hostKey.Destroy()
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: hostKey.CSRDER})

	status, body = secretsReqKey(t, h, http.MethodPost, "/api/v1/issuance-requests", requester,
		"i3-fulfill-open", map[string]any{
			"subject": "qa-design-partner-mtls", "owner_id": ownerID,
			"profile": "service-mtls-30d:1", "csr_pem": string(csrPEM),
			"justification": "prove the design-partner mTLS request can really be fulfilled",
			"origin":        "console",
		})
	if status != http.StatusCreated {
		t.Fatalf("open request: status %d body %s", status, body)
	}
	var opened servedRequest
	if err := json.Unmarshal(body, &opened); err != nil || opened.ID == "" {
		t.Fatalf("decode opened request: %+v err=%v body=%s", opened, err, body)
	}
	status, body = secretsReq(t, h, http.MethodGet, "/api/v1/issuance-requests/"+opened.ID, reviewer, nil)
	if status != http.StatusOK {
		t.Fatalf("read request for review: status %d body %s", status, body)
	}
	var review servedRequest
	if err := json.Unmarshal(body, &review); err != nil || review.CSRIdentifiers == nil ||
		review.CSRIdentifiers.CommonName != csrName || len(review.CSRIdentifiers.DNSNames) != 1 ||
		review.CSRIdentifiers.IPAddresses == nil ||
		review.CSRIdentifiers.DNSNames[0] != csrName || review.CSRIdentifiers.SPKISHA256 == "" ||
		review.CSRIdentifiers.CSRSHA256 == "" || review.CSRIdentifiers.KeyAlgorithm != "ECDSA" ||
		review.CSRIdentifiers.KeyBits != 256 || review.RequestedTTLSeconds != 30*24*60*60 ||
		bytes.Contains(body, []byte("BEGIN CERTIFICATE REQUEST")) {
		t.Fatalf("review view lacks the requested certificate identifiers: %+v err=%v", review, err)
	}

	status, body = secretsReqKey(t, h, http.MethodPost,
		"/api/v1/issuance-requests/"+opened.ID+"/approve", reviewer, "i3-fulfill-approve", nil)
	if status != http.StatusOK {
		t.Fatalf("approve request: status %d body %s", status, body)
	}
	decisionDigest, openedDigest, openedName := "", "", ""
	if err := h.log.Replay(t.Context(), 0, func(event events.Event) error {
		if event.TenantID != h.tenant {
			return nil
		}
		if event.Type == projections.EventIssuanceRequestOpened {
			var openedEvent projections.IssuanceRequestOpened
			if err := json.Unmarshal(event.Data, &openedEvent); err != nil {
				return err
			}
			if openedEvent.ID == opened.ID && openedEvent.CSRIdentifiers != nil {
				openedDigest = openedEvent.CSRIdentifiers.CSRSHA256
				openedName = openedEvent.CSRIdentifiers.CommonName
			}
			return nil
		}
		if event.Type != projections.EventIssuanceRequestDecided {
			return nil
		}
		var decision projections.IssuanceRequestDecided
		if err := json.Unmarshal(event.Data, &decision); err != nil {
			return err
		}
		if decision.ID == opened.ID && decision.Status == issuancerequest.StateApproved {
			decisionDigest = decision.CSRSHA256
		}
		return nil
	}); err != nil || decisionDigest != review.CSRIdentifiers.CSRSHA256 ||
		openedDigest != decisionDigest || openedName != csrName {
		t.Fatalf("request and approval CSR digests = %q, %q; name = %q; want %q, %q (replay error %v)",
			openedDigest, decisionDigest, openedName, review.CSRIdentifiers.CSRSHA256, csrName, err)
	}

	status, body = secretsReqKey(t, h, http.MethodPost,
		"/api/v1/issuance-requests/"+opened.ID+"/prepare", issuer, "issuance-request-prepare:"+opened.ID, nil)
	if status != http.StatusOK {
		t.Fatalf("prepare approved request: status %d body %s", status, body)
	}
	var prepared struct {
		Request  servedRequest `json:"request"`
		Identity struct {
			ID     string `json:"id"`
			Status string `json:"status"`
		} `json:"identity"`
		CSRPEM string `json:"csr_pem"`
	}
	if err := json.Unmarshal(body, &prepared); err != nil {
		t.Fatalf("decode prepared request: %v body=%s", err, body)
	}
	preparedCSR, _ := pem.Decode([]byte(prepared.CSRPEM))
	originalCSR, _ := pem.Decode(csrPEM)
	csrPreserved := preparedCSR != nil && originalCSR != nil && bytes.Equal(preparedCSR.Bytes, originalCSR.Bytes)
	if prepared.Request.Status != issuancerequest.StateApproved || prepared.Request.IdentityID == "" ||
		prepared.Request.IdentityID != prepared.Identity.ID || prepared.Identity.Status != "requested" ||
		!csrPreserved {
		t.Fatalf("prepared response = %+v; CSR DER preserved=%v", prepared, csrPreserved)
	}

	// Completion is evidence-based: an approved row and a prepared identity are
	// not enough. No matching signer result means no "issued" status.
	completionKey := "issuance-request-complete:" + opened.ID
	status, body = secretsReqKey(t, h, http.MethodPost,
		"/api/v1/issuance-requests/"+opened.ID+"/complete", issuer, completionKey, nil)
	if status != http.StatusConflict {
		t.Fatalf("complete before mint: status %d body %s, want 409", status, body)
	}

	issueKey := "issuance-request-issue:" + opened.ID
	// The request-scoped key carries the CSR approved for this request through
	// the guarded issuance transition. A different key pair needs a new review.
	alternative, err := trstcrypto.GenerateHostSubjectKey(csrName, []string{csrName})
	if err != nil {
		t.Fatalf("generate alternative public request: %v", err)
	}
	defer alternative.Destroy()
	alternativePEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: alternative.CSRDER}))
	beforeIssue, err := h.log.LastSequence(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	err = h.srv.orch.TransitionWithSubjectCSR(t.Context(), h.tenant, prepared.Identity.ID,
		orchestrator.StateIssued, "fulfill approved issuance request "+opened.ID, issueKey, alternativePEM)
	if !errors.Is(err, orchestrator.ErrIssuanceRequestNotReady) {
		t.Fatalf("different CSR transition error = %v, want request mismatch", err)
	}
	if afterIssue, err := h.log.LastSequence(t.Context()); err != nil || afterIssue != beforeIssue {
		t.Fatalf("source head after CSR refusal=%d err=%v, want %d", afterIssue, err, beforeIssue)
	}
	status, body = secretsReqKey(t, h, http.MethodPost,
		"/api/v1/identities/"+prepared.Identity.ID+"/transitions", issuer, issueKey, map[string]any{
			"to": "issued", "reason": "fulfill approved issuance request " + opened.ID,
			"subject_csr_pem": prepared.CSRPEM,
		})
	if status != http.StatusOK {
		t.Fatalf("issue prepared identity: status %d body %s", status, body)
	}
	if err := h.srv.Drain(t.Context()); err != nil {
		t.Fatalf("drain request issuance outbox: %v", err)
	}
	certificateKey := "issue:transition:" + issueKey
	preCompletionCerts, preCompletionErr := h.store.ListCertificatesByIssuanceIdempotencyKey(
		t.Context(), h.tenant, certificateKey)
	if preCompletionErr != nil {
		t.Fatalf("read pre-completion certificate evidence: %v", preCompletionErr)
	}
	preCompletionKeys := make([]string, 0, len(preCompletionCerts))
	for _, certificate := range preCompletionCerts {
		preCompletionKeys = append(preCompletionKeys, certificate.IssuanceIdempotencyKey)
	}
	// Re-import through the normal served inventory path before completing the
	// approval. The observation preserves issuance provenance and public output.
	if len(preCompletionCerts) != 1 || len(preCompletionCerts[0].CertificateDER) == 0 {
		t.Fatalf("expected one real pre-completion leaf: %+v", preCompletionCerts)
	}
	status, body = secretsReqKey(t, h, http.MethodPost, "/api/v1/certificates", issuer,
		"i3-fulfill-public-reimport", map[string]any{
			"pem":      string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: preCompletionCerts[0].CertificateDER})),
			"owner_id": ownerID,
		})
	if status != http.StatusCreated {
		t.Fatalf("approved leaf import: %d %s", status, body)
	}
	imported, err := h.store.GetCertificate(t.Context(), h.tenant, preCompletionCerts[0].ID)
	if err != nil || imported.Source != "issued" || !bytes.Equal(imported.CertificatePEM, preCompletionCerts[0].CertificatePEM) {
		t.Fatalf("import changed public issuance or hid provenance: source=%q err=%v", imported.Source, err)
	}
	// A rollover after the signer result is a new rule for the next mint. It
	// cannot rewrite history or strand this already-minted v1 request at
	// "approved". Completion verifies the exact retained v1 revision instead.
	activeProfile, err := h.store.GetActiveProfile(t.Context(), h.tenant, "service-mtls-30d")
	if err != nil {
		t.Fatalf("read active profile before rollover: %v", err)
	}
	rolledProfile, err := h.store.CreateProfileVersion(t.Context(), store.ProfileRecord{
		TenantID: h.tenant, Name: activeProfile.Name, Spec: activeProfile.Spec, CreatedBy: "profile-rollover@example.test",
	})
	if err != nil || rolledProfile.Version != activeProfile.Version+1 {
		t.Fatalf("roll profile after mint: version=%d err=%v", rolledProfile.Version, err)
	}

	status, body = secretsReqKey(t, h, http.MethodPost,
		"/api/v1/issuance-requests/"+opened.ID+"/complete", issuer,
		completionKey, nil)
	if status != http.StatusOK {
		t.Fatalf("complete issued request: status %d body %s; certificate keys=%v", status, body, preCompletionKeys)
	}
	var completed servedRequest
	if err := json.Unmarshal(body, &completed); err != nil {
		t.Fatalf("decode completed request: %v body=%s", err, body)
	}
	if completed.Status != issuancerequest.StateIssued || completed.IdentityID != prepared.Identity.ID ||
		completed.DecidedBy != "reviewer@example.test" || completed.IssuedBy != "issuer@example.test" || completed.IssuedAt == "" {
		t.Fatalf("completed request = %+v", completed)
	}

	certs, err := h.store.ListCertificatesByIssuanceIdempotencyKey(t.Context(), h.tenant, certificateKey)
	if err != nil || len(certs) != 1 {
		t.Fatalf("matching issued certificates = %d err=%v", len(certs), err)
	}
	if certs[0].IssuanceIdempotencyKey != certificateKey || certs[0].Subject == "CN=qa-design-partner-mtls" ||
		(len(certs[0].CertificateDER) == 0 && len(certs[0].CertificatePEM) == 0) {
		t.Fatalf("issued certificate is not bound to the approved request and real CSR name: key=%q subject=%q der=%d pem=%d",
			certs[0].IssuanceIdempotencyKey, certs[0].Subject, len(certs[0].CertificateDER), len(certs[0].CertificatePEM))
	}

	checkSavedCertificateDownload(t, h, certs[0].ID, certs[0].Serial)
	for _, eventType := range []string{"issuance.request.prepared", "identity.issued", "certificate.recorded", "issuance.request.issued"} {
		if !h.hasEvent(t, eventType) {
			t.Fatalf("missing %s event for the fulfilled first-class request", eventType)
		}
	}
}

func TestServedSigningReviewShowsTheExactApprovedCSR(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) { d.RequireApproval = true; d.RequiredApprovals = 2 })
	actor := func(name string, perms ...string) string {
		return seedScopedTokenSubject(t, h.store, h.tenant, name+"@example.test", perms...)
	}
	owner := servedCreateID(t, h, actor("admin", string(authz.OwnersWrite)), "review-owner", "/api/v1/owners", map[string]any{"kind": "workload", "name": "edge"})
	requester := actor("requester", string(authz.CertsRequest), string(authz.CertsRead))
	reviewer := actor("reviewer", string(authz.CertsIssue), string(authz.CertsRead))
	issuer := actor("issuer", string(authz.IdentitiesWrite), string(authz.IdentitiesRead), string(authz.CertsIssue), string(authz.CertsRead), string(authz.CertsWrite))
	const cn = "payments.internal.example.test"
	key, err := trstcrypto.GenerateHostSubjectKey(cn, []string{cn, "web.internal.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	defer key.Destroy()
	csr := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: key.CSRDER}))
	post := func(path, token, key string, input any, want int) []byte {
		t.Helper()
		code, body := secretsReqKey(t, h, http.MethodPost, path, token, key, input)
		if code != want {
			t.Fatalf("%s returned %d, want %d", path, code, want)
		}
		return body
	}
	const requests = "/api/v1/issuance-requests"
	var opened servedRequest
	body := post(requests, requester, "open-for-review", map[string]any{"subject": "Friendly title", "csr_pem": csr, "owner_id": owner}, http.StatusCreated)
	if json.Unmarshal(body, &opened) != nil || opened.ID == "" || opened.CSRIdentifiers == nil {
		t.Fatal("missing opened request")
	}
	path := requests + "/" + opened.ID
	post(path+"/approve", reviewer, "intake-review", nil, http.StatusOK)
	body = post(path+"/prepare", issuer, "prepare-review", nil, http.StatusOK)
	var prepared struct {
		Request servedRequest `json:"request"`
	}
	if json.Unmarshal(body, &prepared) != nil || prepared.Request.IdentityID == "" {
		t.Fatal("missing identity")
	}
	transition := "/api/v1/identities/" + prepared.Request.IdentityID + "/transitions"
	post(transition, issuer, orchestrator.IssuanceRequestIssueIdempotencyKey(opened.ID), map[string]string{"to": "issued", "reason": "review the exact certificate", "subject_csr_pem": csr}, http.StatusForbidden)
	queue := func(tok string) []byte {
		t.Helper()
		code, data := secretsReq(t, h, http.MethodGet, "/api/v1/approval-requests?status=pending&limit=1", tok, nil)
		if code != http.StatusOK || bytes.Contains(data, []byte("BEGIN CERTIFICATE REQUEST")) {
			t.Fatalf("unexpected review response, HTTP %d", code)
		}
		return data
	}
	var list struct {
		Items []struct {
			ResourceID string `json:"resource_id"`
			Review     struct {
				ID        string `json:"issuance_request_id"`
				Requested int64  `json:"requested_ttl_seconds"`
				Effective int64  `json:"effective_ttl_seconds"`
				CSR       struct {
					CN     string   `json:"common_name"`
					Names  []string `json:"dns_names"`
					Digest string   `json:"csr_sha256"`
					Bits   int      `json:"key_bits"`
				} `json:"csr_identifiers"`
			} `json:"certificate_review"`
		} `json:"items"`
	}
	data := queue(reviewer)
	if json.Unmarshal(data, &list) != nil || len(list.Items) != 1 || list.Items[0].ResourceID != prepared.Request.IdentityID {
		t.Fatal("missing signing approval")
	}
	r := list.Items[0].Review
	if r.ID != opened.ID || r.CSR.CN != cn || r.CSR.Digest != trstcrypto.SHA256Hex(key.CSRDER) || r.CSR.Bits != 256 || len(r.CSR.Names) != 2 || r.Requested != 2592000 || r.Effective != 2592000 {
		t.Errorf("signing review does not match the approved CSR and lifetime, details=%+v", r)
	}
	limited := queue(actor("issue-only", string(authz.CertsIssue)))
	if !bytes.Contains(limited, []byte(prepared.Request.IdentityID)) || bytes.Contains(limited, []byte(cn)) || bytes.Contains(limited, []byte("csr_identifiers")) {
		t.Error("issue-only reviewer must see the approval without certificate read details")
	}
}
