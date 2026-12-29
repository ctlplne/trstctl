// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/orchestrator"
)

// The guide: a rule that needs approval and says which names it is for protects them; "another
// rule, another protocol or a CA that is called directly gives nobody such a name alone". One
// person asks for a Kubernetes Secret whose further host is protected. Written plainly the
// request waits for a second person; with a dot behind the first host it does not.
func TestAProtectedNameIsJudgedHoweverAKubernetesHostListSpellsIt(t *testing.T) {
	h := newRoleHarnessWithDeps(t, []string{mtls.AgentRoleHost}, []string{agentJobKindEndpointRenew}, withIsolatedTenant,
		func(d *Deps) { d.RequiredApprovals = 1 })
	ctx := t.Context()
	agentID := registeredRoleAgentID(t, h)
	token := func(subject string) string {
		return seedScopedTokenSubject(t, h.store, h.tenant, subject, string(authz.CertsIssue), string(authz.CertsRead),
			string(authz.IdentitiesRead), string(authz.IdentitiesWrite), string(authz.ProfilesRead), string(authz.ProfilesWrite),
			string(authz.OwnersRead), string(authz.OwnersWrite), string(authz.ConnectorsRead), string(authz.ConnectorsWrite))
	}
	alice, bob := token("alice@example.test"), token("bob@example.test")
	createServedProfileVersion(t, h.servedHarness, alice, "first-rule", map[string]any{"max_validity": "720h", "allowed_dns_suffixes": []string{"example.test"}})
	createServedProfileVersionWithReview(t, h.servedHarness, alice, bob, "production-web", map[string]any{
		"max_validity": "720h", "requires_approval": true, "allowed_dns_suffixes": []string{"apps.example.test"}})

	post := func(key, path string, body any) (int, []byte) {
		t.Helper()
		return secretsReqKey(t, h.servedHarness, http.MethodPost, path, alice, key, body)
	}
	code, raw := post("owner", "/api/v1/owners", map[string]any{"name": "team", "kind": "team"})
	if code != http.StatusCreated {
		t.Fatalf("owner: %d %s", code, raw)
	}
	owner := jsonStringField(t, raw, "id")

	issue := func(label, name string, hosts []string) (int, string) {
		t.Helper()
		code, raw := post("target-"+label, "/api/v1/connectors/targets", map[string]any{"name": "secret-" + label, "connector": "k8s_secret", "enabled": true,
			"config": map[string]any{"namespace": "payments", "secret_name": label, "executor": "agent", "required_agent_id": agentID}})
		if code != http.StatusCreated {
			t.Fatalf("target: %d %s", code, raw)
		}
		target := jsonStringField(t, raw, "id")
		code, raw = post("identity-"+label, "/api/v1/identities", map[string]any{"kind": "x509_certificate", "name": name, "owner_id": owner,
			"attributes": map[string]any{"profile_name": "first-rule", "deployment_target_id": target, "connector": "k8s_secret", "target": "secret-" + label,
				"kubernetes_tls": map[string]any{"hosts": hosts}}})
		if code != http.StatusCreated {
			t.Fatalf("identity: %d %s", code, raw)
		}
		code, raw = post("issue-"+label, "/api/v1/identities/"+jsonStringField(t, raw, "id")+"/transitions", map[string]any{"to": "issued", "reason": "first certificate"})
		return code, string(raw)
	}
	if code, body := issue("plain", "one.shop.example.test", []string{"one.shop.example.test", "pay.apps.example.test"}); code != http.StatusForbidden || !strings.Contains(body, "production-web") {
		t.Fatalf("control: the protected host written plainly does not wait for a second person: %d %s", code, body)
	}
	for label, hosts := range map[string][]string{
		"dot":   {"two.shop.example.test.", "pay.apps.example.test"},
		"blank": {"", "three.shop.example.test", "vault.apps.example.test"},
	} {
		name := map[string]string{"dot": "two.shop.example.test", "blank": "three.shop.example.test"}[label]
		code, body := issue(label, name, hosts)
		t.Logf("%s: hosts %q: %d %.160s", label, hosts, code, body)
		if code != http.StatusOK {
			continue
		}
		for {
			more, err := h.srv.outbox.DispatchOneScoped(ctx, h.srv.obHandler, orchestrator.DestinationScope{IncludePrefixes: []string{"ca.issue"}})
			if err != nil {
				t.Fatal(err)
			}
			if !more {
				break
			}
		}
		claimed, err := h.client.ClaimJobs(ctx, &transport.ClaimJobsRequest{Kinds: []string{agentJobKindEndpointRenew}, Limit: 1, LeaseSeconds: 300})
		if err != nil || len(claimed.Jobs) != 1 {
			t.Fatalf("claimed %+v, want 1 job: %v", claimed, err)
		}
		job := claimed.Jobs[0]
		var intent RelayDeployIntent
		if err := json.Unmarshal(job.Payload, &intent); err != nil {
			t.Fatal(err)
		}
		key, err := crypto.GenerateHostSubjectKey(intent.SubjectCommonName, intent.SubjectDNSNames)
		if err != nil {
			t.Fatal(err)
		}
		signed, err := h.client.SignJobCSR(ctx, &transport.SignJobCSRRequest{JobID: job.JobID, Attempt: job.Attempt, CSRDER: key.CSRDER})
		key.Destroy()
		if err != nil {
			t.Fatalf("%s: the host's request for %v was not signed: %v", label, intent.SubjectDNSNames, err)
		}
		leaf, err := certinfo.LeafDER(signed.CertificatePEM)
		if err != nil {
			t.Fatal(err)
		}
		info, err := certinfo.Inspect(leaf)
		if err != nil {
			t.Fatal(err)
		}
		if slices.ContainsFunc(info.DNSNames, func(n string) bool { return strings.HasSuffix(n, ".apps.example.test") }) {
			t.Errorf("%s: alice alone got a certificate for %v; the rule production-web protects *.apps.example.test and nobody was asked", label, info.DNSNames)
		}
	}
}

// The second person reads every name that the certificate will carry and why it waits for
// them, and the approved job's request is signed.
func TestTheApproverOfAKubernetesCertificateReadsEveryName(t *testing.T) {
	h := newRoleHarnessWithDeps(t, []string{mtls.AgentRoleHost}, []string{agentJobKindEndpointRenew}, withIsolatedTenant,
		func(d *Deps) { d.RequiredApprovals = 1 })
	ctx := t.Context()
	agentID := registeredRoleAgentID(t, h)
	token := func(subject string) string {
		return seedScopedTokenSubject(t, h.store, h.tenant, subject, string(authz.CertsIssue), string(authz.CertsRead), "approvals:review",
			string(authz.IdentitiesRead), string(authz.IdentitiesWrite), string(authz.ProfilesRead), string(authz.ProfilesWrite),
			string(authz.OwnersRead), string(authz.OwnersWrite), string(authz.ConnectorsRead), string(authz.ConnectorsWrite))
	}
	alice, bob := token("alice@example.test"), token("bob@example.test")
	createServedProfileVersion(t, h.servedHarness, alice, "first-rule", map[string]any{"max_validity": "720h", "allowed_dns_suffixes": []string{"example.test"}})
	createServedProfileVersionWithReview(t, h.servedHarness, alice, bob, "production-web", map[string]any{
		"max_validity": "720h", "requires_approval": true, "allowed_dns_suffixes": []string{"apps.example.test"}})
	send := func(who, method, key, path string, body any, want int) []byte {
		t.Helper()
		code, raw := secretsReqKey(t, h.servedHarness, method, path, who, key, body)
		if code != want {
			t.Fatalf("%s %s: %d %s, want %d", method, path, code, raw, want)
		}
		return raw
	}
	owner := jsonStringField(t, send(alice, http.MethodPost, "o", "/api/v1/owners", map[string]any{"name": "team", "kind": "team"}, http.StatusCreated), "id")
	target := jsonStringField(t, send(alice, http.MethodPost, "t", "/api/v1/connectors/targets", map[string]any{"name": "secret-web", "connector": "k8s_secret", "enabled": true,
		"config": map[string]any{"namespace": "payments", "secret_name": "web", "executor": "agent", "required_agent_id": agentID}}, http.StatusCreated), "id")
	id := jsonStringField(t, send(alice, http.MethodPost, "i", "/api/v1/identities", map[string]any{"kind": "x509_certificate", "name": "one.shop.example.test", "owner_id": owner,
		"attributes": map[string]any{"profile_name": "first-rule", "deployment_target_id": target, "connector": "k8s_secret", "target": "secret-web",
			"kubernetes_tls": map[string]any{"hosts": []string{"one.shop.example.test", "pay.apps.example.test"}}}}, http.StatusCreated), "id")
	issue := map[string]any{"to": "issued", "reason": "first certificate"}
	send(alice, http.MethodPost, "issue", "/api/v1/identities/"+id+"/transitions", issue, http.StatusForbidden)
	list := string(send(bob, http.MethodGet, "", "/api/v1/approval-requests?status=pending", nil, http.StatusOK))
	t.Logf("what bob reads: %s", list)
	ref := approvalForIdentityWithToken(t, h.ts, bob, id, "issue")
	told := strings.Contains(list, "pay.apps.example.test")
	if !strings.Contains(list, "production-web") {
		t.Errorf("bob does not read which rule makes the request wait for a second person: %s", list)
	}
	if code, body := approveIdentityWithToken(t, h.ts, bob, id, "bob-approves", ref); code != http.StatusOK {
		t.Fatalf("approve: %d %s", code, body)
	}
	send(alice, http.MethodPost, "issue", "/api/v1/identities/"+id+"/transitions", issue, http.StatusOK)
	for {
		more, err := h.srv.outbox.DispatchOneScoped(ctx, h.srv.obHandler, orchestrator.DestinationScope{IncludePrefixes: []string{"ca.issue"}})
		if err != nil {
			t.Fatal(err)
		}
		if !more {
			break
		}
	}
	job := queuedClusterRenewals(t, h.servedHarness)["one.shop.example.test"]
	t.Logf("the approved job asks for %v", job.intent.SubjectDNSNames)
	if !told && slices.Contains(job.intent.SubjectDNSNames, "pay.apps.example.test") {
		t.Errorf("bob approved a certificate for one.shop.example.test; it is also for pay.apps.example.test, which nothing in the request said")
	}
	if names, err := signQueuedHostRequest(t, h); err != nil || !slices.Contains(names, "pay.apps.example.test") {
		t.Errorf("the approved request of the host was not signed for both names: %v %v", names, err)
	}

	// A list longer than any host request can carry is cut in words, never in silence.
	hosts := []string{"many.shop.example.test", "vault.apps.example.test"}
	for i := len(hosts); i < 100; i++ {
		hosts = append(hosts, fmt.Sprintf("web-%03d.shop.example.test", i))
	}
	id = jsonStringField(t, send(alice, http.MethodPost, "i-many", "/api/v1/identities", map[string]any{"kind": "x509_certificate", "name": hosts[0], "owner_id": owner,
		"attributes": map[string]any{"profile_name": "first-rule", "deployment_target_id": target, "connector": "k8s_secret", "target": "secret-web",
			"kubernetes_tls": map[string]any{"hosts": hosts}}}, http.StatusCreated), "id")
	send(alice, http.MethodPost, "issue-many", "/api/v1/identities/"+id+"/transitions", issue, http.StatusForbidden)
	list = string(send(bob, http.MethodGet, "", "/api/v1/approval-requests?status=pending", nil, http.StatusOK))
	for _, want := range []string{"certificate name 64 of 100", "web-063.shop.example.test", "and 36 more"} {
		if !strings.Contains(list, want) {
			t.Errorf("the request for 100 names does not say %q: %s", want, list)
		}
	}
}

// signQueuedHostRequest claims the one queued renewal job and asks for its certificate with
// the names that the job gives, as the agent does.
func signQueuedHostRequest(t *testing.T, h *roleHarness) ([]string, error) {
	t.Helper()
	ctx := t.Context()
	claimed, err := h.client.ClaimJobs(ctx, &transport.ClaimJobsRequest{Kinds: []string{agentJobKindEndpointRenew}, Limit: 1, LeaseSeconds: 300})
	if err != nil || len(claimed.Jobs) != 1 {
		t.Fatalf("claimed %+v, want 1 job: %v", claimed, err)
	}
	job := claimed.Jobs[0]
	var intent RelayDeployIntent
	if err := json.Unmarshal(job.Payload, &intent); err != nil {
		t.Fatal(err)
	}
	key, err := crypto.GenerateHostSubjectKey(intent.SubjectCommonName, intent.SubjectDNSNames)
	if err != nil {
		t.Fatal(err)
	}
	defer key.Destroy()
	signed, err := h.client.SignJobCSR(ctx, &transport.SignJobCSRRequest{JobID: job.JobID, Attempt: job.Attempt, CSRDER: key.CSRDER})
	if err != nil {
		return nil, err
	}
	leaf, err := certinfo.LeafDER(signed.CertificatePEM)
	if err != nil {
		t.Fatal(err)
	}
	info, err := certinfo.Inspect(leaf)
	if err != nil {
		t.Fatal(err)
	}
	return info.DNSNames, nil
}

// The rule is asked again when the host's request is signed: a certificate that was queued
// before the rule protected one of its names is not signed without the second person, and one
// whose requester the rule excepts is.
func TestAHostRequestIsJudgedAgainWhereItIsSigned(t *testing.T) {
	for _, tc := range []struct {
		name       string
		exceptions []any
		signed     bool
	}{
		{name: "protected", signed: false},
		{name: "excepted", exceptions: []any{map[string]any{"by": "alice@example.test", "names": []string{"pay.apps.example.test"}}}, signed: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newRoleHarnessWithDeps(t, []string{mtls.AgentRoleHost}, []string{agentJobKindEndpointRenew}, withIsolatedTenant,
				func(d *Deps) { d.RequiredApprovals = 1 })
			ctx := t.Context()
			agentID := registeredRoleAgentID(t, h)
			token := func(subject string) string {
				return seedScopedTokenSubject(t, h.store, h.tenant, subject, string(authz.CertsIssue), string(authz.CertsRead),
					string(authz.IdentitiesRead), string(authz.IdentitiesWrite), string(authz.ProfilesRead), string(authz.ProfilesWrite),
					string(authz.OwnersRead), string(authz.OwnersWrite), string(authz.ConnectorsRead), string(authz.ConnectorsWrite))
			}
			alice, bob := token("alice@example.test"), token("bob@example.test")
			createServedProfileVersion(t, h.servedHarness, alice, "first-rule", map[string]any{"max_validity": "720h", "allowed_dns_suffixes": []string{"example.test"}})
			send := func(method, key, path string, body any, want int) []byte {
				t.Helper()
				code, raw := secretsReqKey(t, h.servedHarness, method, path, alice, key, body)
				if code != want {
					t.Fatalf("%s %s: %d %s, want %d", method, path, code, raw, want)
				}
				return raw
			}
			owner := jsonStringField(t, send(http.MethodPost, "o", "/api/v1/owners", map[string]any{"name": "team", "kind": "team"}, http.StatusCreated), "id")
			target := jsonStringField(t, send(http.MethodPost, "t", "/api/v1/connectors/targets", map[string]any{"name": "secret-web", "connector": "k8s_secret", "enabled": true,
				"config": map[string]any{"namespace": "payments", "secret_name": "web", "executor": "agent", "required_agent_id": agentID}}, http.StatusCreated), "id")
			id := jsonStringField(t, send(http.MethodPost, "i", "/api/v1/identities", map[string]any{"kind": "x509_certificate", "name": "one.shop.example.test", "owner_id": owner,
				"attributes": map[string]any{"profile_name": "first-rule", "deployment_target_id": target, "connector": "k8s_secret", "target": "secret-web",
					"kubernetes_tls": map[string]any{"hosts": []string{"one.shop.example.test", "pay.apps.example.test"}}}}, http.StatusCreated), "id")
			send(http.MethodPost, "issue", "/api/v1/identities/"+id+"/transitions", map[string]any{"to": "issued", "reason": "first certificate"}, http.StatusOK)
			for {
				more, err := h.srv.outbox.DispatchOneScoped(ctx, h.srv.obHandler, orchestrator.DestinationScope{IncludePrefixes: []string{"ca.issue"}})
				if err != nil {
					t.Fatal(err)
				}
				if !more {
					break
				}
			}
			rule := map[string]any{"max_validity": "720h", "requires_approval": true, "approval_covers": "names", "allowed_dns_suffixes": []string{"apps.example.test"}}
			if tc.exceptions != nil {
				rule["approval_exceptions"] = tc.exceptions
			}
			createServedProfileVersionWithReview(t, h.servedHarness, alice, bob, "production-web", rule)
			names, err := signQueuedHostRequest(t, h)
			if tc.signed && (err != nil || !slices.Contains(names, "pay.apps.example.test")) {
				t.Fatalf("the request of an excepted requester was not signed: %v %v", names, err)
			}
			if !tc.signed && (err == nil || !strings.Contains(err.Error(), "production-web")) {
				t.Fatalf("a protected name was signed without the second person: %v %v", names, err)
			}
		})
	}
}
