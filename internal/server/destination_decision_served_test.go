// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// Whoever runs the place where a certificate goes has the certificate and its key. So a rule
// that asks a second person for a name asks one again before the certificate goes elsewhere.

// anotherHost is the lab seen from a second machine with an agent of its own.
func (l protectedNameLab) anotherHost(name string) protectedNameLab {
	l.t.Helper()
	own := enrollAgentWithRoles(l.t, l.servedHarness, name, l.serverName, []string{mtls.AgentRoleHost})
	credentials, err := own.Credentials()
	if err != nil {
		l.t.Fatal(err)
	}
	conn, err := transport.Dial(l.channelAddr, credentials)
	if err != nil {
		l.t.Fatal(err)
	}
	l.t.Cleanup(func() { _ = conn.Close() })
	host := *l.roleHarness
	host.client, host.agent, host.identity = transport.NewAgentClient(conn), name, own
	l.roleHarness = &host
	return l
}

func (l protectedNameLab) webServerSettings(certificate string) map[string]any {
	l.t.Helper()
	return map[string]any{"executor": "agent", "required_agent_id": registeredRoleAgentID(l.t, l.roleHarness), "required_agent_role": mtls.AgentRoleHost,
		"profile": "default", "cert_path": certificate, "key_path": "/etc/nginx/shop.key"}
}

func (l protectedNameLab) save(key, target string, settings map[string]any) (int, []byte) {
	l.t.Helper()
	return secretsReqKey(l.t, l.servedHarness, http.MethodPut, "/api/v1/connectors/targets/"+target, l.alice, key,
		map[string]any{"name": "shop-web", "connector": "nginx", "enabled": true, "config": settings})
}

// issueApproved gets the first certificate of an identity whose name a rule protects.
func (l protectedNameLab) issueApproved(identity string) {
	l.t.Helper()
	path, body := "/api/v1/identities/"+identity+"/transitions", map[string]any{"to": "issued", "reason": "first certificate"}
	if code, raw := l.ask("issue "+identity, path, body); code != http.StatusForbidden || !bytes.Contains(raw, []byte("production-web")) {
		l.t.Fatalf("the first certificate does not wait: %d %.300s", code, raw)
	}
	approveWaiting(l.t, l.servedHarness, l.bob)
	l.must("issue "+identity, path, body)
}

func TestServedAProtectedCertificateGoesElsewhereOnlyWithASecondPerson(t *testing.T) {
	l := newProtectedNameLab(t, nil)
	identity, target := l.site(protectedName, nil, nil)
	l.issueApproved(identity)
	if _, err := l.serve(nil); err != nil {
		t.Fatal(err)
	}
	elsewhere := l.anotherHost("alices-machine")
	settings := elsewhere.webServerSettings("/home/alice/pay.crt")
	if code, raw := l.save("save-1", target, settings); code != http.StatusForbidden || !bytes.Contains(raw, []byte("approval_required")) {
		t.Fatalf("one person sends the certificate for %s to another machine: %d %.400s", protectedName, code, raw)
	}
	if still, err := l.store.GetDeploymentTarget(t.Context(), l.tenant, target); err != nil || strings.Contains(string(still.Config), "/home/alice") {
		t.Fatalf("the destination changed without the second person: %s %v", still.Config, err)
	}
	// No other way to the write leaves the question out.
	var undecided *orchestrator.PlaceUndecidedError
	if _, err := l.srv.orch.UpsertDeploymentTarget(t.Context(), l.tenant, store.DeploymentTarget{ID: target, Name: "shop-web", Type: "nginx",
		Config: []byte(jsonText(t, settings)), Enabled: true, EnabledSet: true}); !errors.As(err, &undecided) || !strings.Contains(err.Error(), protectedName) {
		t.Fatalf("the write itself does not ask: %v", err)
	}
	// Where the certificate is looked at afterwards is no other place.
	looked := l.webServerSettings("/etc/nginx/shop.crt")
	looked["verify_address"], looked["verify_server_name"] = "127.0.0.1:8443", protectedName
	if code, raw := l.save("save-2", target, looked); code != http.StatusOK {
		t.Fatalf("the address for the check waits for a second person: %d %.300s", code, raw)
	}
	if code, raw := l.save("save-3", target, settings); code != http.StatusForbidden {
		t.Fatalf("a request for the state before answers for this one: %d %.300s", code, raw)
	}
	l.approveNewest([]string{protectedName, "alices-machine", l.agent, "/etc/nginx/shop.crt", "/home/alice/pay.crt", "production-web"})
	if code, raw := l.save("save-3", target, settings); code != http.StatusOK {
		t.Fatalf("the approved change: %d %.400s", code, raw)
	}
	l.must("renew", "/api/v1/identities/"+identity+"/transitions", map[string]any{"to": "renewing", "reason": "renew it"})
	if _, got, err := elsewhere.signNext(); err != nil || !slices.Contains(got.DNSNames, protectedName) {
		t.Fatalf("the renewal after the approved change: %v %v", got.DNSNames, err)
	}
	// The approval is used: the way back is a change of its own.
	if code, raw := l.save("save-4", target, looked); code != http.StatusForbidden {
		t.Fatalf("the next change needs nobody: %d %.300s", code, raw)
	}
}

// approveNewest lets bob approve the newest waiting request after he has read what it says.
func (l protectedNameLab) approveNewest(says []string) {
	l.t.Helper()
	status, raw := secretsReq(l.t, l.servedHarness, http.MethodGet, "/api/v1/approval-requests?status=pending", l.bob, nil)
	var queue struct {
		Items []struct {
			ID           string `json:"id"`
			IntentDigest string `json:"intent_digest"`
			CreatedAt    string `json:"created_at"`
		} `json:"items"`
	}
	if json.Unmarshal(raw, &queue) != nil || status != http.StatusOK || len(queue.Items) == 0 {
		l.t.Fatalf("queue: %d %.400s", status, raw)
	}
	for _, want := range says {
		if !bytes.Contains(raw, []byte(want)) {
			l.t.Errorf("the second person does not read %q in %s", want, raw)
		}
	}
	newest := slices.MaxFunc(queue.Items, func(a, b struct {
		ID           string `json:"id"`
		IntentDigest string `json:"intent_digest"`
		CreatedAt    string `json:"created_at"`
	}) int {
		return strings.Compare(a.CreatedAt, b.CreatedAt)
	})
	if status, answer := secretsReq(l.t, l.servedHarness, http.MethodPost, "/api/v1/approval-requests/"+newest.ID+"/approvals", l.bob,
		map[string]any{"intent_digest": newest.IntentDigest}); status != http.StatusOK {
		l.t.Fatalf("approve: %d %.400s", status, answer)
	}
}

// A certificate that no rule protects goes where its owner says, as before.
func TestServedAnOrdinaryCertificateMovesWithoutAQuestion(t *testing.T) {
	l := newProtectedNameLab(t, nil)
	identity, target := l.site("www.example.test", nil, nil)
	l.must("issue", "/api/v1/identities/"+identity+"/transitions", map[string]any{"to": "issued", "reason": "first certificate"})
	if _, err := l.serve(nil); err != nil {
		t.Fatal(err)
	}
	if code, raw := l.save("save-1", target, l.anotherHost("second-machine").webServerSettings("/etc/nginx/shop.crt")); code != http.StatusOK {
		t.Fatalf("the change waits: %d %.300s", code, raw)
	}
}

// The first destination of a certificate that had none is a new place too.
func TestServedAFirstDestinationForAProtectedCertificateNeedsASecondPerson(t *testing.T) {
	l := newProtectedNameLab(t, nil)
	owner := jsonStringField(t, l.must("owner", "/api/v1/owners", map[string]any{"name": "payments", "kind": "team"}), "id")
	identity := jsonStringField(t, l.must("identity", "/api/v1/identities", map[string]any{"kind": "x509_certificate", "name": protectedName, "owner_id": owner,
		"attributes": map[string]any{"profile_name": "first-rule"}}), "id")
	l.issueApproved(identity)
	l.dispatch()
	target := jsonStringField(t, l.must("target", "/api/v1/connectors/targets", map[string]any{"name": "shop-web", "connector": "nginx", "enabled": true,
		"config": l.webServerSettings("/etc/nginx/shop.crt")}), "id")
	bind := func() (int, []byte) {
		return l.ask("bind", "/api/v1/identities/"+identity+"/connector-target", map[string]any{"target_id": target})
	}
	if code, raw := bind(); code != http.StatusForbidden || !bytes.Contains(raw, []byte("approval_required")) {
		t.Fatalf("one person gives the certificate for %s a destination: %d %.300s", protectedName, code, raw)
	}
	l.approveNewest([]string{protectedName, "had no destination", "/etc/nginx/shop.crt"})
	if code, raw := bind(); code != http.StatusOK {
		t.Fatalf("the approved destination: %d %.300s", code, raw)
	}
}

// A change set writes the same destination, so it needs the same rights and the same second person.
func TestServedAChangeSetMovesACertificateLikeADirectChange(t *testing.T) {
	l := newProtectedNameLab(t, nil)
	rights := []string{"connectors:read", "connectors:write", "changes:write"}
	author := seedScopedTokenSubject(t, l.store, l.tenant, "carol@example.test", append([]string{"identities:write", "certs:issue"}, rights...)...)
	helper := seedScopedTokenSubject(t, l.store, l.tenant, "dave@example.test", rights...)
	set := func(settings map[string]any) api.ChangeSet {
		return api.ChangeSet{Name: "web servers", DeploymentTargets: []api.BaselineDeploymentTarget{{Key: "pay-web", Name: "shop-web", Connector: "nginx",
			Config: []byte(jsonText(t, settings))}}}
	}
	plan := func(token string, changes api.ChangeSet) (out api.ChangePlan, code int, raw []byte) {
		code, raw = secretsReqKey(t, l.servedHarness, http.MethodPost, "/api/v1/changes/plan", token, "", changes)
		_ = json.Unmarshal(raw, &out)
		return out, code, raw
	}
	apply := func(key string, changes api.ChangeSet, digest string) (out api.ChangeApplication) {
		t.Helper()
		code, raw := secretsReqKey(t, l.servedHarness, http.MethodPost, "/api/v1/changes/apply", author, key, api.ChangeApplyRequest{ChangeSet: changes, PlanDigest: digest})
		if code != http.StatusOK || json.Unmarshal(raw, &out) != nil || len(out.Results) != 1 {
			t.Fatalf("apply: %d %.400s", code, raw)
		}
		return out
	}
	first := set(l.webServerSettings("/etc/nginx/shop.crt"))
	planned, code, raw := plan(author, first)
	if code != http.StatusOK || len(planned.Items) != 1 || len(planned.Items[0].Approvals) != 0 {
		t.Fatalf("the first plan: %d %.400s", code, raw)
	}
	target := apply("first", first, planned.PlanDigest).Results[0].ObjectID
	owner := jsonStringField(t, l.must("owner", "/api/v1/owners", map[string]any{"name": "payments", "kind": "team"}), "id")
	identity := jsonStringField(t, l.must("identity", "/api/v1/identities", map[string]any{"kind": "x509_certificate", "name": protectedName, "owner_id": owner,
		"attributes": map[string]any{"profile_name": "first-rule", "deployment_target_id": target, "connector": "nginx", "target": "shop-web"}}), "id")
	l.issueApproved(identity)
	if _, err := l.serve(nil); err != nil {
		t.Fatal(err)
	}

	moved := set(l.anotherHost("another-machine").webServerSettings("/etc/nginx/shop.crt"))
	if _, code, raw := plan(helper, moved); code != http.StatusForbidden || !bytes.Contains(raw, []byte("certs:issue")) {
		t.Fatalf("somebody who may not issue certificates plans to move one: %d %.300s", code, raw)
	}
	planned, code, raw = plan(author, moved)
	if code != http.StatusOK || len(planned.Items) != 1 || len(planned.Items[0].Approvals) != 1 || !strings.Contains(planned.Items[0].Approvals[0], protectedName) {
		t.Fatalf("the plan does not say that a second person decides: %d %.400s", code, raw)
	}
	if result := apply("move", moved, planned.PlanDigest); result.Complete || result.Results[0].Outcome != api.BaselinePendingApproval || result.Results[0].ApprovalRequestID == "" {
		t.Fatalf("the change set moved the certificate, or does not name the request: %+v", result)
	}
	// The destination that is deleted and made again is still the one that the identity names.
	if code, raw := secretsReqKey(t, l.servedHarness, http.MethodDelete, "/api/v1/connectors/targets/"+target, l.alice, "delete", nil); code != http.StatusNoContent {
		t.Fatalf("delete: %d %.300s", code, raw)
	}
	if _, code, raw := plan(helper, moved); code != http.StatusForbidden || !bytes.Contains(raw, []byte("certs:issue")) {
		t.Fatalf("somebody who may not issue certificates makes the destination again elsewhere: %d %.300s", code, raw)
	}
	if again, code, raw := plan(author, moved); code != http.StatusOK || len(again.Items) != 1 || len(again.Items[0].Approvals) != 1 {
		t.Fatalf("the plan to make the destination again does not say that a second person decides: %d %.400s", code, raw)
	} else if result := apply("make it again", moved, again.PlanDigest); result.Results[0].Outcome != api.BaselinePendingApproval {
		t.Fatalf("the destination was made again elsewhere without a second person: %+v", result)
	}
	planned, _, _ = plan(author, first)
	if result := apply("as before", first, planned.PlanDigest); !result.Complete {
		t.Fatalf("the destination as it was waits: %+v", result)
	}
	planned, _, _ = plan(author, moved)
	if result := apply("move after all", moved, planned.PlanDigest); result.Results[0].Outcome != api.BaselinePendingApproval {
		t.Fatalf("the change after all of that: %+v", result)
	}
	l.approveNewest([]string{protectedName, "another-machine"})
	if result := apply("move again", moved, planned.PlanDigest); !result.Complete || result.Results[0].Outcome != api.BaselineUpdated {
		t.Fatalf("the approved change set: %+v", result)
	}
}

// Where two people decide about every certificate, they also decide where every certificate goes.
func TestServedEveryCertificateStaysWhereTwoPeopleDecide(t *testing.T) {
	l := newProtectedNameLab(t, nil, func(d *Deps) { d.EnablePolicyGate, d.RequireApproval = true, true })
	identity, target := l.site("www.example.test", nil, nil)
	issue := func() (int, []byte) {
		return l.ask("issue", "/api/v1/identities/"+identity+"/transitions", map[string]any{"to": "issued", "reason": "first certificate"})
	}
	if code, raw := issue(); code != http.StatusForbidden || !bytes.Contains(raw, []byte("identity_approval_required")) {
		t.Fatalf("the first certificate did not wait for a second person: %d %.400s", code, raw)
	}
	approveWaiting(t, l.servedHarness, l.bob)
	if code, raw := issue(); code != http.StatusOK {
		t.Fatalf("the first certificate: %d %.400s", code, raw)
	}
	if _, err := l.serve(nil); err != nil {
		t.Fatal(err)
	}
	move := func() (int, []byte) {
		return l.save("move", target, l.anotherHost("second-machine").webServerSettings("/etc/nginx/shop.crt"))
	}
	if code, raw := move(); code != http.StatusForbidden || !bytes.Contains(raw, []byte("approval_required")) {
		t.Fatalf("one person sends a certificate to another machine: %d %.300s", code, raw)
	}
}

// A Kubernetes source that is saved with another cluster agent writes that agent into its
// destinations when it runs. A protected certificate stays where it is until a second person agrees.
func TestServedAKubernetesSourceMovesAProtectedCertificateOnlyWithASecondPerson(t *testing.T) {
	l := newProtectedNameLab(t, nil)
	first, second := registeredRoleAgentID(t, l.roleHarness), registeredRoleAgentID(t, l.anotherHost("another-cluster").roleHarness)
	owner := jsonStringField(t, l.must("owner", "/api/v1/owners", map[string]any{"name": "payments", "kind": "team"}), "id")
	settings := func(agent string) map[string]any {
		return map[string]any{"cluster_agent_id": agent, "owner_id": owner, "resources": []map[string]any{{"kind": "Ingress", "namespace": "payments", "name": "web",
			"tls_secret_name": "web-tls", "hosts": []string{protectedName}}}}
	}
	rights := []string{"discovery:read", "discovery:write", "identities:write", "connectors:write"}
	preparer := seedScopedTokenSubject(t, l.store, l.tenant, "preparer@example.test", rights...)
	author := seedScopedTokenSubject(t, l.store, l.tenant, "alice@example.test", append([]string{"certs:issue"}, rights...)...)
	source := createKubernetesTLSSource(t, l.servedHarness, preparer, settings(first))
	runKubernetesTLSSource(t, l.servedHarness, preparer, source)
	const ref = "Ingress:payments/web"
	target, identity := kubernetesTLSStableID(l.tenant, source, ref, "target"), kubernetesTLSStableID(l.tenant, source, ref, "identity")
	l.must("rule", "/api/v1/identities/"+identity+"/profile", map[string]any{"profile_name": "first-rule", "reason": "the rule for web servers"})
	l.issueApproved(identity)

	save := func(token, key, agent string) (int, []byte) {
		return secretsReqKey(t, l.servedHarness, http.MethodPut, "/api/v1/discovery/sources/"+source, token, key,
			map[string]any{"name": "k8s-delivery", "kind": "k8s_ingress_gateway", "config": settings(agent)})
	}
	if code, raw := save(preparer, "helper-moves", second); code != http.StatusForbidden || !bytes.Contains(raw, []byte("certs:issue")) {
		t.Fatalf("somebody who may not issue certificates moves them to another cluster: %d %.300s", code, raw)
	}
	if code, raw := secretsReqKey(t, l.servedHarness, http.MethodPost, "/api/v1/discovery/sources", preparer, "helper-replaces",
		map[string]any{"name": "k8s-delivery", "kind": "k8s_ingress_gateway", "config": settings(second)}); code != http.StatusForbidden {
		t.Fatalf("a source of the same name does what a change may not: %d %.300s", code, raw)
	}
	if code, raw := save(author, "author-moves", second); code != http.StatusOK {
		t.Fatalf("save the source: %d %.300s", code, raw)
	}
	agentOf := func() string {
		t.Helper()
		saved, err := l.store.GetDeploymentTarget(t.Context(), l.tenant, target)
		if err != nil {
			t.Fatal(err)
		}
		return jsonStringField(t, saved.Config, "required_agent_id")
	}
	if run := runKubernetesTLSSource(t, l.servedHarness, author, source); len(run.TargetResults) != 1 || run.TargetResults[0].Status != "not_delivered" ||
		!strings.Contains(run.TargetResults[0].Error, "second person") || agentOf() != first {
		t.Fatalf("the run moved the certificate, or does not say what to do: %+v, agent %s", run, agentOf())
	}
	name, config := "", map[string]any{}
	if saved, err := l.store.GetDeploymentTarget(t.Context(), l.tenant, target); err != nil || json.Unmarshal(saved.Config, &config) != nil {
		t.Fatal(err)
	} else {
		name = saved.Name
	}
	config["required_agent_id"] = second
	saveTarget := func() (int, []byte) {
		return secretsReqKey(t, l.servedHarness, http.MethodPut, "/api/v1/connectors/targets/"+target, l.alice, "move-target",
			map[string]any{"name": name, "connector": "k8s_secret", "enabled": true, "config": config})
	}
	if code, raw := saveTarget(); code != http.StatusForbidden {
		t.Fatalf("the destination changes without a second person: %d %.300s", code, raw)
	}
	l.approveNewest([]string{protectedName, "another-cluster"})
	if code, raw := saveTarget(); code != http.StatusOK {
		t.Fatalf("the approved destination: %d %.300s", code, raw)
	}
	if run := runKubernetesTLSSource(t, l.servedHarness, author, source); len(run.TargetResults) != 1 || strings.Contains(run.TargetResults[0].Error, "second person") || agentOf() != second {
		t.Fatalf("the run after the approval: %+v, agent %s", run, agentOf())
	}
}

// Another rule changes how long a certificate lasts and what it is for. The renewal at its set
// time asks nobody for the names that it has, so the change of the rule asks.
func TestServedAnotherRuleForAProtectedCertificateNeedsASecondPerson(t *testing.T) {
	l := newProtectedNameLab(t, nil)
	identity, _ := l.site(protectedName, nil, nil)
	createServedProfileVersionWithReview(t, l.servedHarness, l.alice, l.bob, "long-clients", map[string]any{"max_validity": "4000h", "default_validity": "4000h",
		"allowed_dns_suffixes": []string{"example.test"}, "allowed_protocols": []string{"api"}, "allowed_key_algorithms": []string{"ECDSA"}, "allowed_ekus": []string{"clientAuth"}})
	change := func(key string, preview bool) (int, []byte) {
		return l.ask(key, "/api/v1/identities/"+identity+"/profile", map[string]any{"profile_name": "long-clients", "reason": "it lives longer", "preview": preview})
	}
	l.issueApproved(identity)
	if _, err := l.serve(nil); err != nil {
		t.Fatal(err)
	}
	if code, raw := change("look", true); code != http.StatusOK || !bytes.Contains(raw, []byte(`"change_approval_required":true`)) || !bytes.Contains(raw, []byte(protectedName)) {
		t.Fatalf("the preview does not say that a second person decides: %d %.500s", code, raw)
	}
	if code, raw := change("change", false); code != http.StatusForbidden || !bytes.Contains(raw, []byte("approval_required")) {
		t.Fatalf("one person changes the rule of a protected certificate: %d %.400s", code, raw)
	}
	l.approveNewest([]string{"long-clients"})
	if code, raw := change("change", false); code != http.StatusOK {
		t.Fatalf("the approved change: %d %.400s", code, raw)
	}
}

// Each destination of an ordered rollout gets the certificate and its key.
func TestServedAnOrderForAProtectedCertificateNeedsASecondPerson(t *testing.T) {
	lab := newRolloutLabWith(t, "ordered-name.test", true, 0, nil, func(d *Deps) { d.RequiredApprovals = 1 })
	author, reviewer := seedScopedTokenSubject(t, lab.store, lab.tenant, "first-admin", "*"), seedScopedTokenSubject(t, lab.store, lab.tenant, "second-admin", "*")
	order := maps.Clone(lab.order)
	order["revision"], order["reason"], order["name"] = 1, "a shorter name", "shop"
	save := func(key string) (int, []byte) {
		return secretsReqKey(t, lab.servedHarness, http.MethodPut, "/api/v1/ordered-rollouts/"+lab.rollout, author, key, order)
	}
	createServedProfileVersionWithReview(t, lab.servedHarness, author, reviewer, "production-web", map[string]any{
		"max_validity": "720h", "requires_approval": true, "allowed_dns_suffixes": []string{"ordered-name.test"}})
	if code, raw := save("change"); code != http.StatusForbidden || !bytes.Contains(raw, []byte("approval_required")) {
		t.Fatalf("one person decides where a protected certificate goes: %d %.400s", code, raw)
	}
	if code, raw := decideAs(t, lab.servedHarness, reviewer, func() (int, []byte) { return save("change") }); code != http.StatusOK {
		t.Fatalf("the approved order: %d %.400s", code, raw)
	}
}
