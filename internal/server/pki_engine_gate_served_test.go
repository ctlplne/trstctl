// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/idemgc"
	"trstctl.com/trstctl/internal/policy"
	"trstctl.com/trstctl/internal/profile"
	"trstctl.com/trstctl/internal/store"
)

func pkiGateCSRDER(t *testing.T, commonName string, names ...string) []byte {
	t.Helper()
	key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	defer key.Destroy()
	der, err := crypto.CreateCertificateRequest(crypto.CertificateRequestTemplate{CommonName: commonName, DNSNames: names}, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func pkiGateCSR(t *testing.T, commonName string, names ...string) string {
	t.Helper()
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: pkiGateCSRDER(t, commonName, names...)}))
}

type pkiGateQueue struct {
	Items []servedApprovalRef `json:"items"`
}

// approveWaiting lets another person approve the one request that waits, and
// returns what that person read in the queue before.
func approveWaiting(t *testing.T, h *servedHarness, reviewer string) []byte {
	t.Helper()
	status, raw := secretsReq(t, h, http.MethodGet, "/api/v1/approval-requests?status=pending", reviewer, nil)
	var queue pkiGateQueue
	if err := json.Unmarshal(raw, &queue); err != nil || status != http.StatusOK || len(queue.Items) != 1 {
		t.Fatalf("queue = %d %s", status, raw)
	}
	if status, answer := secretsReq(t, h, http.MethodPost, "/api/v1/approval-requests/"+queue.Items[0].ID+"/approvals", reviewer,
		map[string]any{"intent_digest": queue.Items[0].IntentDigest}); status != http.StatusOK {
		t.Fatalf("approve = %d %s", status, answer)
	}
	return raw
}

// A person who asks puts a harmless name first and the one that matters behind it.
func TestServedPKIEngineShowsTheSecondPersonEveryName(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, withSecretsEnabled(t, nil), func(d *Deps) { d.RequiredApprovals = 1 })
	admin := seedScopedTokenSubject(t, h.store, h.tenant, "rule-admin", "profiles:read", "profiles:write")
	asker := seedScopedTokenSubject(t, h.store, h.tenant, "asker", "secrets:write", "certs:issue")
	ruleReviewer := seedScopedTokenSubject(t, h.store, h.tenant, "rule-reviewer", "profiles:read", "profiles:write")
	createServedProfileVersionWithReview(t, h, admin, ruleReviewer, "reviewed", map[string]any{
		"allowed_dns_suffixes": []string{"dev.test"}, "requires_approval": true, "max_validity": "12h"})
	request := map[string]any{"csr": pkiGateCSR(t, "status-page.dev.test", "status-page.dev.test", "payroll.dev.test")}
	status, raw := secretsReqKey(t, h, http.MethodPost, "/v1/pki/sign/reviewed", asker, "held", request)
	if status != http.StatusForbidden {
		t.Fatalf("the rule did not wait for a second person: %d %s", status, raw)
	}
	reviewer := seedScopedTokenSubject(t, h.store, h.tenant, "reviewer-1", "certs:issue", "certs:read", "approvals:review")
	seen := approveWaiting(t, h, reviewer)
	for _, want := range []string{"status-page.dev.test", "payroll.dev.test", "12 hours"} {
		if !bytes.Contains(seen, []byte(want)) {
			t.Errorf("the second person does not read %q: %s", want, seen)
		}
	}
}

// Every way that asks the lifecycle rule gives it the same input, so a rule that
// refuses a name refuses it from the PKI engine too.
func TestServedPKIEngineNamesReachTheLifecycleRule(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, withSecretsEnabled(t, nil), func(d *Deps) { d.EnablePolicyGate = true })
	admin := seedScopedTokenSubject(t, h.store, h.tenant, "rule-admin", "*")
	createServedProfileVersion(t, h, admin, "web", map[string]any{"allowed_dns_suffixes": []string{"dev.test"}, "max_validity": "24h"})
	const module = `package trstctl.policy

default allow := false

refused if {
	input.action == "issue"
	some name in input.request.dns_names
	endswith(name, ".payments.dev.test")
}

reason := "names under payments.dev.test are issued by the payments team" if refused

allow if not refused
`
	status, raw := secretsReq(t, h, http.MethodPost, "/api/v1/policy/versions", admin, map[string]any{"module": module})
	var version struct {
		ID string `json:"id"`
	}
	if status != http.StatusCreated || json.Unmarshal(raw, &version) != nil {
		t.Fatalf("create rule = %d %s", status, raw)
	}
	if status, raw = secretsReq(t, h, http.MethodPost, "/api/v1/policy/versions/"+version.ID+"/activate", admin, map[string]any{"reason": "payments"}); status != http.StatusOK {
		t.Fatalf("activate = %d %s", status, raw)
	}
	const name = "card.payments.dev.test"
	for _, way := range []struct {
		path string
		body map[string]any
	}{
		{"/v1/pki/sign/web", map[string]any{"csr": pkiGateCSR(t, "harmless.dev.test", "harmless.dev.test", name)}},
		{"/v1/pki/issue/web", map[string]any{"common_name": name}},
		{"/api/v1/secrets/pki", map[string]any{"csr_pem": pkiGateCSR(t, name, name), "role": "web"}},
		{"/api/v1/secrets/pki/preview", map[string]any{"csr_pem": pkiGateCSR(t, name, name), "role": "web"}},
	} {
		status, raw := secretsReq(t, h, http.MethodPost, way.path, admin, way.body)
		if !strings.Contains(string(raw), "payments team") {
			t.Errorf("%s for %s = %d %.300s, want the lifecycle rule's refusal", way.path, name, status, raw)
		}
	}
}

// An organization without a certificate rule has the same second person and the
// same lifecycle rule in front of the engine as in front of an identity.
func TestServedPKIEngineWithoutARuleAsksLikeAnIdentity(t *testing.T) {
	for _, control := range []struct {
		name, says string
		set        func(*Deps)
	}{
		{"two people decide", "approval_required", func(d *Deps) { d.RequireApproval, d.RequiredApprovals = true, 1 }},
		{"the lifecycle rule is on", "denied by policy", func(d *Deps) { d.EnablePolicyGate = true }},
	} {
		t.Run(control.name, func(t *testing.T) {
			h := newOperatingServedHarness(t, config.Protocols{}, withSecretsEnabled(t, nil), control.set)
			one := seedScopedTokenSubject(t, h.store, h.tenant, "one-person", "*")
			const name = "vpn.bank.example.test"
			for _, way := range []struct {
				path string
				body map[string]any
			}{
				{"/v1/pki/sign/anything", map[string]any{"csr": pkiGateCSR(t, name, name), "ttl": "720h"}},
				{"/v1/pki/issue/anything", map[string]any{"common_name": name}},
				{"/api/v1/secrets/pki", map[string]any{"csr_pem": pkiGateCSR(t, name, name)}},
			} {
				status, raw := secretsReq(t, h, http.MethodPost, way.path, one, way.body)
				if status != http.StatusForbidden || !strings.Contains(string(raw), control.says) && !strings.Contains(string(raw), "dual control") {
					t.Errorf("%s = %d %.300s, want %q", way.path, status, raw, control.says)
				}
			}
			if h.hasEvent(t, "certificate.recorded") {
				t.Fatal("the engine signed although one person alone may not")
			}
		})
	}
}

// Without a certificate rule an approval gives one certificate. A renewal of the
// same names asks again, and the old command repeated after its answer was
// forgotten signs nothing.
func TestServedPKIEngineApprovalWithoutARuleIsSpentOnce(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, withSecretsEnabled(t, nil), func(d *Deps) { d.RequireApproval, d.RequiredApprovals = true, 1 })
	asker := seedScopedTokenSubject(t, h.store, h.tenant, "asker", "secrets:write", "certs:issue")
	reviewer := seedScopedTokenSubject(t, h.store, h.tenant, "reviewer-1", "certs:issue", "certs:read", "approvals:review")
	request := map[string]any{"csr": pkiGateCSR(t, "vpn.dev.test", "vpn.dev.test", "second.dev.test"), "ttl": "1h"}
	send := func(key string) (int, pkiEngineAnswer) {
		return pkiEngineSign(t, h, asker, key, "/v1/pki/sign/anything", request)
	}
	if status, answer := send("first"); status != http.StatusForbidden {
		t.Fatalf("one person alone = %d %+v", status, answer)
	}
	if seen := approveWaiting(t, h, reviewer); !bytes.Contains(seen, []byte("second.dev.test")) {
		t.Fatalf("the second person does not read every name: %s", seen)
	}
	status, answer := send("first")
	if status != http.StatusOK {
		t.Fatalf("approved request = %d %v", status, answer.Errors)
	}
	block, _ := pem.Decode([]byte(answer.Data.Certificate))
	if info, err := certinfo.Inspect(block.Bytes); err != nil || !slices.Contains(info.DNSNames, "second.dev.test") {
		t.Fatalf("certificate = %+v, %v", info, err)
	}
	if status, answer := send("renewal"); status != http.StatusForbidden {
		t.Fatalf("renewal of the same names = %d %+v, want a new approval", status, answer)
	}
	if _, err := h.store.SystemPool().Exec(t.Context(), `UPDATE idempotency_keys SET completed_at = completed_at - interval '8 days' WHERE completed_at IS NOT NULL`); err != nil {
		t.Fatal(err)
	}
	if _, err := h.store.SystemPool().Exec(t.Context(), `UPDATE operation_approval_requests SET consumed_at = consumed_at - interval '8 days' WHERE consumed_at IS NOT NULL`); err != nil {
		t.Fatal(err)
	}
	if _, err := idemgc.New(h.store, 0).Sweep(t.Context()); err != nil {
		t.Fatal(err)
	}
	if status, answer := send("first"); status != http.StatusForbidden || !strings.Contains(strings.Join(answer.Errors, " "), "already used") {
		t.Fatalf("the old command a week later = %d %+v", status, answer)
	}
}

// policyRequests are the request facts of the lifecycle rule's decisions, in order.
func policyRequests(t *testing.T, h *servedHarness) []policy.DecisionRecord {
	t.Helper()
	var out []policy.DecisionRecord
	if err := h.log.Replay(t.Context(), 0, func(e events.Event) error {
		var record policy.DecisionRecord
		if e.Type == "policy.decision" && json.Unmarshal(e.Data, &record) == nil {
			out = append(out, record)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

// Every caller of the gate that holds a certificate request gives the lifecycle
// rule the input that the ordinary way gives it. A new way in belongs in this
// table; TestEveryGateCallerIsListed in internal/api finds it.
func TestServedEveryWayInGivesTheLifecycleRuleTheSameInput(t *testing.T) {
	const external = "corp-ca"
	h := newOperatingServedHarness(t, config.Protocols{EST: config.ProtocolToggle{Enabled: true, TenantID: servedTestTenant}},
		withSecretsEnabled(t, nil), func(d *Deps) {
			d.EnablePolicyGate = true
			d.PolicyModule = "package trstctl.policy\ndefault allow := false\nreason := \"table test refuses all\""
			d.DefaultProfile = "web"
			d.ExternalCAs = []ExternalCA{{ID: external, Type: "adcs", TenantID: servedTestTenant, CA: newIdempotentExternalCA(external)}}
		})
	issuer := seedServedAPIToken(t, t.Context(), h.store, h.tenant, "table-issuer", []string{"*"})
	second := seedServedAPIToken(t, t.Context(), h.store, h.tenant, "table-second", []string{"issuers:write", "issuers:read", "certs:issue"})
	rootSpec := map[string]any{"common_name": "table CA", "max_path_len": 1, "ttl_seconds": int64((30 * 24 * time.Hour).Seconds()),
		"permitted_dns_domains": []string{"dev.test"}, "extended_key_usages": []string{"serverAuth"}, "signature_algorithm": "ecdsa-p256"}
	ceremony := createCACeremony(t, h, issuer, "create_root", "", rootSpec, 1, "table-ceremony")
	approveCACeremony(t, h, second, ceremony.ID, 1, "table-ceremony-decision")
	root := createRootCA(t, h, issuer, ceremony.ID, rootSpec, "table-root")
	validity := profile.Duration(12 * time.Hour)
	for _, rule := range []profile.CertificateProfile{
		{Name: "web", MaxValidity: validity},
		// A rule with a CA of your own is for enrollment protocols; the PKI engine cannot use it.
		{Name: "private", MaxValidity: validity, ManagedCAID: root.ID, AllowedProtocols: []string{"est"}},
		{Name: "outside", MaxValidity: validity, UpstreamExternalCA: external},
	} {
		storeServerTestProfile(t, h.store, h.tenant, rule.Name, rule)
	}

	const name = "app.dev.test"
	csrDER := pkiGateCSRDER(t, name, name, "two.dev.test")
	csrPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}))
	owner, err := h.srv.orch.CreateOwner(t.Context(), h.tenant, "team", "web", "")
	if err != nil {
		t.Fatal(err)
	}
	identity, err := h.srv.orch.CreateIdentity(t.Context(), h.tenant, store.Identity{Kind: store.KindX509Certificate, Name: name,
		OwnerID: owner.ID, Attributes: json.RawMessage(`{"profile_name":"web"}`)})
	if err != nil {
		t.Fatal(err)
	}

	decided := func(way string, send func()) policy.RequestFacts {
		t.Helper()
		before := len(policyRequests(t, h))
		send()
		after := policyRequests(t, h)
		if len(after) == before || after[len(after)-1].Request == nil {
			t.Fatalf("%s: the lifecycle rule was not asked", way)
		}
		facts := *after[len(after)-1].Request
		if facts.Issuer == nil || facts.Key == nil {
			t.Fatalf("%s: input without issuer or key: %+v", way, facts)
		}
		return facts
	}
	post := func(way, path string, body map[string]any) policy.RequestFacts {
		return decided(way, func() {
			status, raw := secretsReq(t, h, http.MethodPost, path, issuer, body)
			if status != http.StatusForbidden {
				t.Fatalf("%s = %d %s", way, status, raw)
			}
		})
	}
	ordinary := post("identity", "/api/v1/identities/"+identity.ID+"/transitions",
		map[string]any{"to": "issued", "reason": "table", "subject_csr_pem": csrPEM})
	managed := post("managed CA", "/api/v1/ca/authorities/"+root.ID+"/issue",
		map[string]any{"csr_pem": csrPEM, "profile_name": "private"})
	upstream := post("external CA", "/api/v1/external-cas/"+external+"/issue",
		map[string]any{"csr_pem": csrPEM, "profile_name": "outside", "dns_names": []string{name, "two.dev.test"}, "ttl_seconds": 43200})
	est := decided("EST", func() {
		req, err := http.NewRequest(http.MethodPost, h.ts.URL+"/.well-known/est/simpleenroll",
			strings.NewReader(base64.StdEncoding.EncodeToString(csrDER)))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/pkcs10")
		req.Header.Set("Authorization", "Bearer "+issuer)
		resp, err := h.ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = readAllClose(resp)
	})

	privateCA := ordinary
	privateCA.Issuer = &policy.IssuerFacts{Source: "private", ID: root.ID}
	for _, row := range []struct {
		way       string
		got, want policy.RequestFacts
	}{
		{"EST", est, ordinary},
		{"engine sign, platform CA", post("engine sign", "/v1/pki/sign/web", map[string]any{"csr": csrPEM}), ordinary},
		{"engine native, platform CA", post("engine native", "/api/v1/secrets/pki", map[string]any{"csr_pem": csrPEM, "role": "web"}), ordinary},
		{"managed CA leaf", managed, privateCA},
		{"engine, external CA", post("engine external", "/v1/pki/sign/outside", map[string]any{"csr": csrPEM}), upstream},
	} {
		got, want := row.got, row.want
		if got.CommonName != want.CommonName || !slices.Equal(got.DNSNames, want.DNSNames) || !slices.Equal(got.IPAddresses, want.IPAddresses) ||
			!slices.Equal(got.EmailAddresses, want.EmailAddresses) || !slices.Equal(got.URIs, want.URIs) || *got.Key != *want.Key ||
			got.LifetimeHours != want.LifetimeHours || got.Issuer.Source != want.Issuer.Source || got.Issuer.ID != want.Issuer.ID {
			t.Errorf("%s gives the rule\n %+v key %+v issuer %+v\nand the ordinary way of that CA gives\n %+v key %+v issuer %+v",
				row.way, got, *got.Key, *got.Issuer, want, *want.Key, *want.Issuer)
		}
	}
}

// A deny rule written for certs:issue keeps stopping the routes that were given
// a narrower permission of their own.
func TestServedDenyRuleForIssuanceStopsAttestedCertificates(t *testing.T) {
	const module = `package trstctl.abac

default deny := false
default reason := ""

deny if {
	input.permission == "certs:issue"
	input.env.change_window != "true"
}

reason := "no certificate outside a change window" if deny
`
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.EnableABAC, d.ABACModule, d.ABACEnvironment = true, module, map[string]string{"change_window": "false"}
	})
	token := seedScopedTokenSubject(t, h.store, h.tenant, "pipeline", "certs:issue")
	for _, path := range []string{
		"/api/v1/ssh/certificates/preview",
		"/api/v1/workloads/attested-issuance/preview",
		"/api/v1/workloads/attested-issuance",
		"/api/v1/ssh/attested-user-certs/preview",
		"/api/v1/ssh/attested-user-certs",
	} {
		status, raw := secretsReq(t, h, http.MethodPost, path, token, map[string]any{})
		if status != http.StatusForbidden || !strings.Contains(string(raw), "change window") {
			t.Errorf("%s passes the rule that stops every certificate outside a change window: %d %.160s", path, status, raw)
		}
	}
}
