// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/attest"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

const agentOwnershipAllowPolicy = `package trstctl.policy

default allow := false

default reason := "not permitted"

allow if input.action == "issue"
`

// agentLab is a broker with one Kubernetes trust source, a person who may only
// issue and an administrator.
type agentLab struct {
	t               *testing.T
	h               *servedHarness
	authority       *crypto.LockedSigner
	issuer          string
	signer          *countingEphemeralDigestSigner
	owner, stranger string
	admin           string
}

func agentLabDeps(d *Deps) {
	d.AgentBroker = AgentBrokerConfig{Enabled: true, TrustDomain: "served.test", PolicyModule: agentOwnershipAllowPolicy,
		Attestors: []attest.Attestor{servedBrokerAttestor{}}}
}

func newAgentLab(t *testing.T, options ...func(*Deps)) *agentLab {
	t.Helper()
	h := newServedHarness(t, config.Protocols{}, append([]func(*Deps){agentLabDeps}, options...)...)
	registerServedTenant(t, h, "Agent ownership")
	authority, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(authority.Destroy)
	l := &agentLab{t: t, h: h, authority: authority, issuer: "https://cluster-" + events.NewID() + ".example"}
	l.owner = seedScopedTokenSubject(t, h.store, h.tenant, "researcher-job", "certs:issue", "certs:read", "issuers:write")
	l.stranger = seedScopedTokenSubject(t, h.store, h.tenant, "helper-job", "certs:issue")
	l.admin = seedScopedTokenSubject(t, h.store, h.tenant, "agent-admin", "access:write", "access:read", "certs:issue", "certs:read")
	jwk, err := crypto.PublicJWK(authority.Public(), "served-clock-key")
	if err != nil {
		t.Fatal(err)
	}
	if status, raw := secretsReqKey(t, h, http.MethodPost, "/api/v1/workloads/attester-trust-sources", l.owner, "agent-lab-trust", map[string]any{
		"name": "agent-lab", "method": "k8s_sat", "issuer": l.issuer, "audience": "trstctl", "jwks": crypto.JWKS{Keys: []crypto.JWK{jwk}},
	}); status != http.StatusCreated {
		t.Fatalf("trust source: HTTP %d %s", status, raw)
	}
	l.countSignatures()
	return l
}

func (l *agentLab) countSignatures() {
	l.signer = &countingEphemeralDigestSigner{DigestSigner: l.h.srv.agentBroker.caSigner}
	l.h.srv.agentBroker.caSigner = l.signer
}

// request is one issuance request of the service account qa/sa with its own
// valid proof and its own key.
func (l *agentLab) request(agentID, sa string, scopes ...string) map[string]any {
	l.t.Helper()
	body := servedClockProofBody(l.t, l.authority, servedAttestedPublicKeyPEM(l.t), func(claims map[string]any) {
		claims["iss"], claims["sub"] = l.issuer, "system:serviceaccount:qa:"+sa
		claims["kubernetes.io"] = map[string]any{"namespace": "qa", "serviceaccount": map[string]any{"name": sa}}
		claims["jti"] = events.NewID()
	})
	if len(scopes) == 0 {
		scopes = []string{"tool:invoices.read"}
	}
	body["agent_id"], body["scopes"] = agentID, scopes
	return body
}

func (l *agentLab) issue(token string, body map[string]any) (int, []byte) {
	l.t.Helper()
	return secretsReqKey(l.t, l.h, http.MethodPost, "/api/v1/broker/agent-identities", token, events.NewID(), body)
}

func (l *agentLab) mustIssue(agentID, sa string) {
	l.t.Helper()
	if status, raw := l.issue(l.owner, l.request(agentID, sa)); status != http.StatusCreated {
		l.t.Fatalf("issue %s as %s: HTTP %d %s", agentID, sa, status, raw)
	}
}

func (l *agentLab) keys(agentID string) string {
	l.t.Helper()
	status, raw := secretsReq(l.t, l.h, http.MethodGet, "/agent-keys/"+l.h.tenant+"/"+url.PathEscape(agentID)+"/jwks.json", "", nil)
	if status != http.StatusOK {
		l.t.Fatalf("key set of %s: HTTP %d %s", agentID, status, raw)
	}
	return string(raw)
}

// refused replays the attack: the request must be refused, nothing signed and
// the published keys of the ID unchanged.
func (l *agentLab) refused(when, agentID string, body map[string]any, want string) {
	l.t.Helper()
	signed, published := l.signer.calls.Load(), l.keys(strings.TrimSpace(agentID))
	status, raw := l.issue(l.stranger, body)
	if (status != http.StatusForbidden && status != http.StatusUnprocessableEntity) || !strings.Contains(string(raw), want) {
		l.t.Fatalf("%s: HTTP %d %s, want a refusal that says %q", when, status, raw, want)
	}
	if strings.Contains(string(raw), "ns/qa/sa/researcher") {
		l.t.Fatalf("%s: the refusal names the workload that holds the ID: %s", when, raw)
	}
	if l.signer.calls.Load() != signed {
		l.t.Fatalf("%s: something was signed", when)
	}
	if after := l.keys(strings.TrimSpace(agentID)); after != published {
		l.t.Fatalf("%s: the published key set changed", when)
	}
}

func (l *agentLab) call(method, path, token string, body any, want int) []byte {
	l.t.Helper()
	status, raw := secretsReqKey(l.t, l.h, method, path, token, events.NewID(), body)
	if status != want {
		l.t.Fatalf("%s %s: HTTP %d %s, want %d", method, path, status, raw, want)
	}
	return raw
}

func TestServedAgentIDBelongsToItsWorkload(t *testing.T) {
	l := newAgentLab(t)
	h := l.h
	const elsewhere = "belongs to another workload"
	l.mustIssue("researcher", "researcher")
	if !strings.Contains(l.keys("researcher"), `"kid"`) {
		t.Fatal("the agent published no key")
	}

	l.refused("first attempt", "researcher", l.request("researcher", "helper", "tool:invoices.write"), elsewhere)
	for _, spelling := range []string{"Researcher", "RESEARCHER"} {
		l.refused("spelling "+spelling, "researcher", l.request(spelling, "helper"), "differs only in spelling")
	}
	l.refused("surrounding space", "researcher", l.request(" researcher ", "helper"), elsewhere)
	l.refused("hidden character", "researcher", l.request("researcher\u200b", "helper"), "an agent ID has at most")
	other := l.request("researcher", "helper")
	other["method"], other["payload_base64"] = "stub_broker", "Z2VudWluZQ=="
	l.refused("another method", "researcher", other, elsewhere)

	// The preview answers as the request would.
	status, raw := secretsReqKey(t, h, http.MethodPost, "/api/v1/broker/agent-identities/preview", l.stranger, "", l.request("researcher", "helper"))
	var preview struct {
		Ready    bool     `json:"ready"`
		Blockers []string `json:"blockers"`
		Subject  string   `json:"attested_subject"`
	}
	if status != http.StatusOK || json.Unmarshal(raw, &preview) != nil || preview.Ready || preview.Subject != "ns/qa/sa/helper" ||
		!strings.Contains(strings.Join(preview.Blockers, " "), elsewhere) {
		t.Fatalf("preview of the attack: HTTP %d %s", status, raw)
	}

	// Both workloads ask for a free ID at once: one of them holds it afterwards.
	var wg sync.WaitGroup
	bodies := []map[string]any{}
	for i := 0; i < 4; i++ {
		bodies = append(bodies, l.request("shared-tool", []string{"left", "right"}[i%2]))
	}
	signedBefore := l.signer.calls.Load()
	statuses := make([]int, len(bodies))
	replies := make([][]byte, len(bodies))
	for i := range bodies {
		wg.Add(1)
		go func() {
			defer wg.Done()
			statuses[i], replies[i] = l.issue(l.owner, bodies[i])
		}()
	}
	wg.Wait()
	winners, issued := map[string]bool{}, 0
	for i := range bodies {
		switch statuses[i] {
		case http.StatusCreated:
			var out struct {
				Subject string `json:"subject"`
			}
			if err := json.Unmarshal(replies[i], &out); err != nil {
				t.Fatal(err)
			}
			winners[out.Subject], issued = true, issued+1
		case http.StatusForbidden:
		default:
			t.Fatalf("parallel request: HTTP %d %s", statuses[i], replies[i])
		}
	}
	if len(winners) != 1 || issued != 2 || l.signer.calls.Load()-signedBefore != 2 {
		t.Fatalf("parallel first use: winners %v, %d issued, %d signatures", winners, issued, l.signer.calls.Load()-signedBefore)
	}

	// After the holder's certificates are over, the ID is still its own.
	short := l.request("brief", "researcher")
	short["ttl_seconds"] = 1
	if status, raw := l.issue(l.owner, short); status != http.StatusCreated {
		t.Fatalf("short identity: HTTP %d %s", status, raw)
	}
	time.Sleep(3 * time.Second)
	if strings.Contains(l.keys("brief"), `"kid"`) {
		t.Fatal("the short identity has not expired")
	}
	l.refused("after expiry", "brief", l.request("brief", "helper"), elsewhere)

	// After a restart.
	restarted, err := Build(context.Background(), func() Deps {
		d := Deps{Store: h.store, Log: h.log, Signer: h.signer, SignAuthorizer: h.authz, CACertFile: h.caFile, KEK: h.kek}
		agentLabDeps(&d)
		return d
	}())
	if err != nil {
		t.Fatal(err)
	}
	cleanupServedServer(t, restarted)
	h.ts.Close()
	h.srv, h.ts = restarted, httptest.NewServer(restarted.Handler())
	t.Cleanup(h.ts.Close)
	l.countSignatures()
	l.refused("after a restart", "researcher", l.request("researcher", "helper"), elsewhere)

	// After the read model is restored from the log.
	if err := h.srv.proj.Rebuild(t.Context(), h.log); err != nil {
		t.Fatal(err)
	}
	l.refused("after a restore", "researcher", l.request("researcher", "helper"), elsewhere)
	l.mustIssue("researcher", "researcher")
}

// An installation from before bindings has certificates and no binding.
func TestServedAgentIDFromEarlierCertificates(t *testing.T) {
	l := newAgentLab(t)
	h := l.h
	// inTenant changes the read model directly, to stand for what an earlier
	// release left.
	inTenant := func(statement string) {
		t.Helper()
		if err := h.store.WithTenant(t.Context(), h.tenant, func(tx pgx.Tx) error {
			_, err := tx.Exec(t.Context(), statement, h.tenant)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	forget := func() { inTenant(`DELETE FROM broker_agents WHERE tenant_id = $1`) }
	l.mustIssue("researcher", "researcher")
	l.mustIssue("mixed", "researcher")
	forget()
	l.mustIssue("unrelated", "unrelated")
	l.refused("history names one workload", "researcher", l.request("researcher", "helper"), "belongs to another workload")
	bound, found, err := h.store.GetBrokerAgent(t.Context(), h.tenant, "researcher")
	if err != nil || !found || bound.Subject != "ns/qa/sa/researcher" || bound.BoundSource != store.BrokerAgentFromHistory {
		t.Fatalf("binding from history = %+v %v %v", bound, found, err)
	}
	if countEvents(t, h, projections.EventBrokerAgentBound, `"source":"history"`) != 1 {
		t.Fatal("the binding from history is not an event")
	}

	// History names no issuer. The next identity records the one it proved, and
	// the same account of another cluster is refused from then on.
	elsewhere := *l
	elsewhere.issuer = "https://other-cluster.example"
	jwk, err := crypto.PublicJWK(l.authority.Public(), "served-clock-key")
	if err != nil {
		t.Fatal(err)
	}
	if status, raw := secretsReqKey(t, h, http.MethodPost, "/api/v1/workloads/attester-trust-sources", l.owner, "agent-lab-other", map[string]any{
		"name": "agent-lab-other", "method": "k8s_sat", "issuer": elsewhere.issuer, "audience": "trstctl", "jwks": crypto.JWKS{Keys: []crypto.JWK{jwk}},
	}); status != http.StatusCreated {
		t.Fatalf("second trust source: HTTP %d %s", status, raw)
	}
	l.mustIssue("researcher", "researcher")
	if bound, _, err = h.store.GetBrokerAgent(t.Context(), h.tenant, "researcher"); err != nil || bound.Issuer != l.issuer {
		t.Fatalf("the binding does not hold the proven issuer: %+v %v", bound, err)
	}
	l.refused("the same account of another cluster", "researcher", elsewhere.request("researcher", "researcher"), "belongs to another workload")
	if err := h.srv.proj.Rebuild(t.Context(), h.log); err != nil {
		t.Fatal(err)
	}
	l.refused("another cluster after a restore", "researcher", elsewhere.request("researcher", "researcher"), "belongs to another workload")

	// Two workloads got one ID before the upgrade: here through a release, after
	// which the bindings are forgotten. Nobody is guessed.
	l.call(http.MethodPost, "/api/v1/broker/agents/mixed/release", l.admin, map[string]any{"reason": "superseded"}, http.StatusOK)
	l.mustIssue("mixed", "helper")
	forget()
	l.mustIssueRefused("mixed", "researcher", "do not show one workload")
	l.mustIssueRefused("mixed", "helper", "do not show one workload")
	if strings.Contains(l.keys("mixed"), `"kid"`) {
		t.Fatal("an ID that waits for a person publishes keys")
	}
	var list struct {
		Items []struct {
			AgentID string `json:"agent_id"`
			State   string `json:"state"`
		} `json:"items"`
	}
	if err := json.Unmarshal(l.call(http.MethodGet, "/api/v1/broker/agents", l.admin, nil, http.StatusOK), &list); err != nil {
		t.Fatal(err)
	}
	waiting := false
	for _, item := range list.Items {
		waiting = waiting || item.AgentID == "mixed" && item.State == "waiting"
	}
	if !waiting {
		t.Fatalf("the ID that waits is not listed: %+v", list)
	}
	l.call(http.MethodPut, "/api/v1/broker/agents/mixed", l.admin, map[string]any{
		"method": "k8s_sat", "subject": "ns/qa/sa/researcher", "scopes": []string{"tool:invoices.read"}}, http.StatusOK)
	l.mustIssue("mixed", "researcher")
	if keys := l.keys("mixed"); strings.Count(keys, `"kid"`) != 1 {
		t.Fatalf("the registered workload publishes its own keys alone: %s", keys)
	}
}

func (l *agentLab) mustIssueRefused(agentID, sa, want string) {
	l.t.Helper()
	signed := l.signer.calls.Load()
	if status, raw := l.issue(l.owner, l.request(agentID, sa)); status != http.StatusForbidden || !strings.Contains(string(raw), want) || l.signer.calls.Load() != signed {
		l.t.Fatalf("issue %s as %s: HTTP %d %s, want a refusal that says %q", agentID, sa, status, raw, want)
	}
}

func countEvents(t *testing.T, h *servedHarness, eventType, contains string) int {
	t.Helper()
	n := 0
	if err := h.log.Replay(t.Context(), 1, func(ev events.Event) error {
		if ev.Type == eventType && ev.TenantID == h.tenant && strings.Contains(string(ev.Data), contains) {
			n++
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestServedAgentRegistrationLimitsReleaseAndWithdrawal(t *testing.T) {
	l := newAgentLab(t)
	h := l.h
	registration := map[string]any{"method": "k8s_sat", "subject": "ns/qa/sa/planner-*", "scopes": []string{"tool:plan"},
		"max_ttl_seconds": 60, "requesters": []string{"researcher-job"}, "principals": []string{"researcher-job"}}
	// A token that issues cannot decide who an agent is.
	l.call(http.MethodPut, "/api/v1/broker/agents/planner", l.owner, registration, http.StatusForbidden)
	l.call(http.MethodPost, "/api/v1/broker/agents/planner/release", l.stranger, map[string]any{"reason": "superseded"}, http.StatusForbidden)
	// Nor can it close one: withdrawing needs the same right.
	l.call(http.MethodPost, "/api/v1/broker/agents/planner/withdraw", l.stranger, map[string]any{"reason": "keyCompromise"}, http.StatusForbidden)
	l.call(http.MethodPut, "/api/v1/broker/agents/planner", l.admin, registration, http.StatusOK)

	plan := func(sa string, scope string) map[string]any { return l.request("planner", sa, scope) }
	l.refused("registered for another subject", "planner", plan("helper", "tool:plan"), "does not let you ask")
	if status, raw := l.issue(l.owner, plan("helper", "tool:plan")); status != http.StatusForbidden || !strings.Contains(string(raw), "belongs to another workload") {
		t.Fatalf("a registered ID asked for by another workload: HTTP %d %s", status, raw)
	}
	status, raw := l.issue(l.owner, plan("planner-1", "tool:pay"))
	if status != http.StatusForbidden || !strings.Contains(string(raw), "does not allow the scope") {
		t.Fatalf("scope outside the registration: HTTP %d %s", status, raw)
	}
	status, raw = l.issue(l.owner, plan("planner-1", "tool:plan"))
	var issued struct {
		NotAfter time.Time `json:"not_after"`
	}
	if status != http.StatusCreated || json.Unmarshal(raw, &issued) != nil || time.Until(issued.NotAfter) > 2*time.Minute {
		t.Fatalf("registered lifetime: HTTP %d %s", status, raw)
	}

	// What the planner's sign-in asked for is named, and withdrawn with it.
	l.mustIssue("helper", "helper")
	var preview struct {
		Live      int      `json:"live_certificates"`
		Requested []string `json:"requested_agent_ids"`
	}
	if err := json.Unmarshal(l.call(http.MethodGet, "/api/v1/broker/agents/planner/withdrawal", l.admin, nil, http.StatusOK), &preview); err != nil ||
		preview.Live != 1 || !containsString(preview.Requested, "helper") {
		t.Fatalf("withdrawal preview = %+v (%v)", preview, err)
	}
	var withdrawn struct {
		Revoked int `json:"revoked_certificates"`
	}
	if err := json.Unmarshal(l.call(http.MethodPost, "/api/v1/broker/agents/planner/withdraw", l.admin,
		map[string]any{"reason": "keyCompromise", "also_agent_ids": []string{"helper"}}, http.StatusOK), &withdrawn); err != nil || withdrawn.Revoked != 2 {
		t.Fatalf("withdrawal = %+v (%v)", withdrawn, err)
	}
	if strings.Contains(l.keys("planner")+l.keys("helper"), `"kid"`) {
		t.Fatal("a withdrawn agent still publishes keys")
	}
	l.mustIssueRefused("planner", "planner-1", "was withdrawn")
	// Restored from the log, the agent stays withdrawn.
	if err := h.srv.proj.Rebuild(t.Context(), h.log); err != nil {
		t.Fatal(err)
	}
	l.mustIssueRefused("helper", "helper", "was withdrawn")

	// Releasing frees the ID for another workload.
	l.call(http.MethodPost, "/api/v1/broker/agents/helper/release", l.admin, map[string]any{"reason": "affiliationChanged"}, http.StatusOK)
	l.mustIssue("helper", "new-helper")
	// A change ends what the workload before it holds.
	l.call(http.MethodPut, "/api/v1/broker/agents/helper", l.admin, map[string]any{
		"method": "k8s_sat", "subject": "ns/qa/sa/other", "scopes": []string{"tool:invoices.read"}}, http.StatusOK)
	if strings.Contains(l.keys("helper"), `"kid"`) {
		t.Fatal("the workload that lost the ID still publishes a key")
	}
	l.mustIssueRefused("helper", "new-helper", "belongs to another workload")

	h.srv.agentBroker.requireRegistration = true
	l.mustIssueRefused("nobody-registered-this", "helper", "is not registered")
	l.mustIssue("helper", "other")
}

// Where changes need a second person, a registration waits for one.
func TestServedAgentRegistrationNeedsASecondPersonWhereChangesDo(t *testing.T) {
	l := newAgentLab(t, func(d *Deps) { d.RequireApproval, d.RequiredApprovals = true, 1 })
	h := l.h
	reviewer := seedScopedTokenSubject(t, h.store, h.tenant, "access-reviewer", "access:approve", "access:read")
	body := map[string]any{"method": "k8s_sat", "subject": "ns/qa/sa/researcher", "scopes": []string{"tool:invoices.read"}}
	const path = "/api/v1/broker/agents/researcher"
	status, raw := secretsReqKey(t, h, http.MethodPut, path, l.admin, "agent-register", body)
	var refusal struct {
		Code    string `json:"code"`
		Request string `json:"approval_request_id"`
	}
	if status != http.StatusForbidden || json.Unmarshal(raw, &refusal) != nil || refusal.Code != "broker_agent_approval_required" || refusal.Request == "" {
		t.Fatalf("registration without a second person: HTTP %d %s", status, raw)
	}
	if _, found, err := h.store.GetBrokerAgent(t.Context(), h.tenant, "researcher"); err != nil || found {
		t.Fatalf("a registration that waits changed the binding (%v)", err)
	}
	request, err := h.store.GetOperationApproval(t.Context(), h.tenant, refusal.Request)
	if err != nil {
		t.Fatal(err)
	}
	l.call(http.MethodPost, "/api/v1/approval-requests/"+request.ID+"/approvals", reviewer,
		map[string]any{"intent_digest": request.IntentDigest, "reason": "the researcher runs as this account"}, http.StatusOK)
	// The approval is for this ID: it admits no other.
	if status, raw := secretsReqKey(t, h, http.MethodPut, "/api/v1/broker/agents/other", l.admin, "agent-register-other", body); status != http.StatusForbidden {
		t.Fatalf("an approval of one ID admitted another: HTTP %d %s", status, raw)
	}
	if status, raw := secretsReqKey(t, h, http.MethodPut, path, l.admin, "agent-register", body); status != http.StatusOK {
		t.Fatalf("approved registration: HTTP %d %s", status, raw)
	}
	if err := h.srv.proj.Rebuild(t.Context(), h.log); err != nil {
		t.Fatal(err)
	}
	bound, found, err := h.store.GetBrokerAgent(t.Context(), h.tenant, "researcher")
	if err != nil || !found || !bound.Registered || bound.Subject != "ns/qa/sa/researcher" {
		t.Fatalf("registration after a restore = %+v %v %v", bound, found, err)
	}
}

// A policy sees the name asked for and the proof in one input, so it can compare them.
func TestServedAgentPolicyComparesTheProofWithTheName(t *testing.T) {
	const byName = `package trstctl.policy

default allow := false

default reason := "the service account does not have the agent's name"

allow if {
	input.action == "issue"
	input.subject == input.attrs.agent_id
	input.actor == input.attrs.requester
	input.attrs.attestation_checked
	input.attrs.attested_subject == sprintf("ns/qa/sa/%s", [input.attrs.agent_id])
	"k8s:namespace:qa" in input.attrs.attested_selectors
}
`
	l := newAgentLab(t, func(d *Deps) { d.AgentBroker.PolicyModule = byName })
	signed := l.signer.calls.Load()
	if status, raw := l.issue(l.owner, l.request("researcher", "helper")); status != http.StatusForbidden ||
		!strings.Contains(string(raw), "does not have the agent's name") || l.signer.calls.Load() != signed {
		t.Fatalf("policy refusal: HTTP %d %s", status, raw)
	}
	// A refused workload does not take the ID.
	l.mustIssue("researcher", "researcher")
}

// A revocation that fails in the middle leaves every named agent withdrawn, and
// the same command finishes without another approval.
func TestServedAgentWithdrawalFinishesAfterAFailedRevocation(t *testing.T) {
	var lab *agentLab
	var resolved, failAt atomic.Int32
	l := newAgentLab(t, func(d *Deps) {
		d.RequireApproval, d.RequiredApprovals = true, 1
		d.APIOptions = append(d.APIOptions, api.WithCertificateRevocationAuthority(func(ctx context.Context, c store.Certificate) (string, error) {
			if resolved.Add(1) == failAt.Load() {
				return "", errors.New("the revocation authority is away")
			}
			return lab.h.srv.certificateRevocationAuthority(ctx, c)
		}))
	})
	lab = l
	h := l.h
	reviewer := seedScopedTokenSubject(t, h.store, h.tenant, "cert-reviewer", "certs:issue", "certs:read")
	l.mustIssue("researcher", "researcher")
	l.mustIssue("helper", "helper")

	const path = "/api/v1/broker/agents/researcher/withdraw"
	body := map[string]any{"reason": "keyCompromise", "also_agent_ids": []string{"helper"}}
	status, raw := secretsReqKey(t, h, http.MethodPost, path, l.admin, "agent-withdraw", body)
	var refusal struct {
		Request string `json:"approval_request_id"`
	}
	if status != http.StatusForbidden || json.Unmarshal(raw, &refusal) != nil || refusal.Request == "" {
		t.Fatalf("withdrawal without a second person: HTTP %d %s", status, raw)
	}
	request, err := h.store.GetOperationApproval(t.Context(), h.tenant, refusal.Request)
	if err != nil {
		t.Fatal(err)
	}
	l.call(http.MethodPost, "/api/v1/approval-requests/"+request.ID+"/approvals", reviewer,
		map[string]any{"intent_digest": request.IntentDigest, "reason": "the agent is stolen"}, http.StatusOK)

	failAt.Store(resolved.Load() + 2)
	if status, raw := secretsReqKey(t, h, http.MethodPost, path, l.admin, "agent-withdraw", body); status < http.StatusInternalServerError {
		t.Fatalf("withdrawal with a failing authority: HTTP %d %s", status, raw)
	}
	// The second revocation failed. Neither agent can get a new identity.
	l.mustIssueRefused("researcher", "researcher", "was withdrawn")
	l.mustIssueRefused("helper", "helper", "was withdrawn")

	status, raw = secretsReqKey(t, h, http.MethodPost, path, l.admin, "agent-withdraw", body)
	var done struct {
		Revoked int `json:"revoked_certificates"`
	}
	if status != http.StatusOK || json.Unmarshal(raw, &done) != nil || done.Revoked != 1 {
		t.Fatalf("the repeated command: HTTP %d %s", status, raw)
	}
	if strings.Contains(l.keys("researcher")+l.keys("helper"), `"kid"`) {
		t.Fatal("a withdrawn agent still publishes keys")
	}
}
