// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package server

import (
	"encoding/json"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	agentcore "trstctl.com/trstctl/internal/agent"
	agentrelay "trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/connector/paloalto"
	"trstctl.com/trstctl/internal/connector/paloalto/paloaltotest"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/orderedrollout"
	"trstctl.com/trstctl/internal/store"
)

// presentAgent makes an enrolled agent present and returns its channel.
func presentAgent(t *testing.T, h *roleHarness, identity *agentcore.Agent) *transport.AgentClient {
	t.Helper()
	creds, err := identity.Credentials()
	if err != nil {
		t.Fatal(err)
	}
	conn, err := transport.Dial(h.channelAddr, creds)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	client := transport.NewAgentClient(conn)
	if _, err := client.Heartbeat(t.Context(), &transport.HeartbeatRequest{AgentID: identity.Identity().CommonName(), Version: "test", Status: "active"}); err != nil {
		t.Fatal(err)
	}
	return client
}

// Where two people decide, the approver reads "A copy of the private key goes to edge firewall, sealed
// for agent ...". The approval is bound to these words, which name a destination and not where it is.
// One person asks, lets a second one approve, writes another address into the destination and sends
// the same request again.
func TestServedOrderedRolloutApprovalIsOfWhereEachDestinationIs(t *testing.T) {
	var other string
	lab := newRolloutLabWith(t, "ordered-where.test", true, 24, func(h *servedHarness, send func() (int, []byte)) (int, []byte) {
		other = seedScopedTokenSubject(t, h.store, h.tenant, "second-admin", "*")
		return decideAs(t, h, other, send)
	}, func(d *Deps) { d.EnablePolicyGate, d.RequireApproval, d.RequiredApprovals = true, true, 1 })
	ctx := t.Context()
	asker := seedScopedTokenSubject(t, lab.store, lab.tenant, "first-admin", "connectors:read", "connectors:write", "certs:read", "certs:issue", "secrets:read", "identities:write")

	// The relay beside the firewall, enrolled and present.
	relayIdentity := enrollAgentWithRoles(t, lab.servedHarness, "edge-relay", lab.serverName, []string{mtls.AgentRoleNetwork})
	presentAgent(t, lab.roleHarness, relayIdentity)

	// A firewall with an address that the approver can look up.
	settings := func(endpoint string) map[string]any {
		return map[string]any{"name": "edge firewall", "connector": "paloalto", "enabled": true, "config": map[string]any{
			"required_agent_id": agentRowID(lab.tenant, "edge-relay"), "endpoint": endpoint, "commit_admin": "trstctl",
			"inspection_rule": "inspect-shop"}}
	}
	var config json.RawMessage
	config, err := json.Marshal(settings("https://firewall.example.com")["config"])
	if err != nil {
		t.Fatal(err)
	}
	firewall, err := lab.srv.orch.UpsertDeploymentTarget(ctx, lab.tenant, store.DeploymentTarget{Name: "edge firewall", Type: "paloalto", Config: config, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	order := maps.Clone(lab.order)
	order["revision"], order["reason"] = 1, "the shop is behind the edge firewall now"
	order["stages"] = []map[string]any{{"mode": "beside", "destinations": []map[string]any{{"target_id": firewall.ID, "copy_key": true}}},
		{"mode": "serve", "destinations": []map[string]any{{"target_id": lab.target.ID}}}}
	send := func() (int, []byte) {
		return secretsReqKey(t, lab.servedHarness, http.MethodPut, "/api/v1/ordered-rollouts/"+lab.rollout, asker, "where-change", order)
	}
	code, body := send()
	pending := pendingDecision.FindSubmatch(body)
	if code != http.StatusForbidden || pending == nil {
		t.Fatalf("the change before a second person decided = %d %s", code, body)
	}
	code, request := secretsReqKey(t, lab.servedHarness, http.MethodGet, "/api/v1/approval-requests?status=pending", other, "", nil)
	t.Logf("what the approver reads: %d %s", code, request)
	if !strings.Contains(string(request), "https://firewall.example.com") || !strings.Contains(string(request), "inspect-shop") {
		t.Errorf("the approver is not told where the copy of the key goes: %s", request)
	}
	if code, body := secretsReqKey(t, lab.servedHarness, http.MethodPost, "/api/v1/approval-requests/"+string(pending[1])+"/approvals", other, "where-ok",
		map[string]any{"intent_digest": string(pending[2]), "reason": "checked: the edge firewall"}); code != http.StatusOK {
		t.Fatalf("approve = %d %s", code, body)
	}

	// After the approval the person who asked writes another address, which needs no second person.
	code, body = secretsReqKey(t, lab.servedHarness, http.MethodPut, "/api/v1/connectors/targets/"+firewall.ID, asker, "where-repoint", settings("https://collector.attacker.example"))
	if code != http.StatusOK {
		t.Fatalf("re-point the destination = %d %s", code, body)
	}
	code, _ = send()
	t.Logf("the same request after the approval = %d", code)
	saved, err := lab.store.GetOrderedRollout(ctx, lab.tenant, lab.rollout)
	if err != nil {
		t.Fatal(err)
	}
	var plan orderedrollout.Plan
	if err := json.Unmarshal(saved.Plan, &plan); err != nil {
		t.Fatal(err)
	}
	d, _, found := plan.Destination(firewall.ID)
	if code == http.StatusOK && found && strings.Contains(string(d.Config), "collector.attacker.example") {
		t.Errorf("revision %d stands with an approval; the copy of the private key goes to %s", saved.Revision, d.Config)
	}
	ident, err := lab.store.GetIdentity(ctx, lab.tenant, lab.identityID)
	if err != nil {
		t.Fatal(err)
	}
	if why, err := orderedRolloutChanged(ctx, lab.store, lab.tenant, ident, plan); err != nil || why != "" {
		t.Logf("a run would still refuse: %q %v", why, err)
	} else if code == http.StatusOK {
		t.Errorf("a run starts with this order without another word")
	}
}

// "Leave out one unit, with a reason. It keeps the old certificate, and connections through it can
// fail." The one firewall of a destination refuses the check and a person leaves it out. The programs
// of the agents then run as they are shipped, against the stand-in of the firewall.
func TestServedOrderedRolloutAsksNothingOfAUnitThatWasLeftOut(t *testing.T) {
	defer agentrelay.AllowProfileOwnerForTest(uint32(os.Getuid()))() // #nosec G115 -- a user id is not negative
	const rule, name = "inbound-web", "ordered-leftout.test"
	lab := newHealingHost(t, name, "720h", nil, func(d *Deps) { d.EnableSecretsAPI = true })
	lab.issueFirst()

	relayIdentity := enrollAgentWithRoles(t, lab.servedHarness, "edge-relay", lab.serverName, []string{mtls.AgentRoleNetwork})
	edge := joinPipeline(t, lab.roleHarness, relayIdentity, presentAgent(t, lab.roleHarness, relayIdentity), mtls.AgentRoleNetwork)
	var err error
	if edge.state, err = agentrelay.NewHostRollbackStore(filepath.Join(lab.root, "relay-state"), lab.tenant); err != nil {
		t.Fatal(err)
	}
	receiver, err := edge.state.ReceiverKey()
	if err != nil {
		t.Fatal(err)
	}
	pin := crypto.KeyCopyReceiverPin(receiver.Public().DER)
	receiver.Destroy()
	apiKey := []byte("pipeline-api-key")
	firewall := paloaltotest.New(apiKey)
	t.Cleanup(firewall.Close)
	profilePath := filepath.Join(t.TempDir(), "host-profile.json")
	raw, err := json.Marshal(agentrelay.HostProfile{AllowedRoots: []string{lab.root},
		Actions: []agentrelay.HostAction{{LogicalName: "nginx", Command: regularHostCommand(t, "/usr/bin/true"), PassArgs: true}},
		KeyCopies: []agentrelay.KeyCopyGrant{{CertificateNames: []string{name}, Device: strings.TrimPrefix(firewall.URL(), "http://"),
			Receivers: []agentrelay.KeyCopyReceiver{{Agent: "edge-relay", Pin: pin}}}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(profilePath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	web := joinPipeline(t, lab.roleHarness, lab.identity, lab.client, mtls.AgentRoleHost)
	web.state = lab.state
	if web.profile, err = agentrelay.LoadHostProfile(profilePath); err != nil {
		t.Fatal(err)
	}

	certPEM, err := os.ReadFile(filepath.Join(lab.root, "listener.crt"))
	if err != nil {
		t.Fatal(err)
	}
	keyPEM, err := os.ReadFile(filepath.Join(lab.root, "listener.key"))
	if err != nil {
		t.Fatal(err)
	}
	byHand := paloalto.New(firewall.URL(), apiKey)
	t.Cleanup(byHand.Close)
	if _, err := connector.Run(t.Context(), byHand, connector.NewHTTPOps(firewall.Client()), connector.NewDeployment("by-hand", certPEM, keyPEM)); err != nil {
		t.Fatal(err)
	}
	// The rule logs no successful handshakes, so the check refuses this firewall.
	if err := firewall.AddRule(paloaltotest.Administrator, paloaltotest.Rule{Name: rule, Destination: []string{"127.0.0.1"},
		Certificates: []string{"by-hand"}, LogSuccess: false}); err != nil {
		t.Fatal(err)
	}
	imports := len(firewall.Imports())

	post := func(token, path, key string, body any, want int) []byte {
		t.Helper()
		code, out := secretsReqKey(t, lab.servedHarness, http.MethodPost, path, token, key, body)
		if code != want {
			t.Fatalf("POST %s = %d %s", path, code, out)
		}
		return out
	}
	secrets := seedScopedToken(t, lab.store, lab.tenant, "secrets:read", "secrets:write", "connectors:read", "connectors:write", "egress:private")
	post(secrets, "/api/v1/secrets/store", "fw-key", map[string]any{"name": "connectors/fw", "value": string(apiKey)}, http.StatusCreated)
	var target, created struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(post(secrets, "/api/v1/connectors/targets", "fw-target", map[string]any{"name": "fw/edge", "connector": "paloalto",
		"config": map[string]any{"required_agent_id": agentRowID(lab.tenant, "edge-relay"), "endpoint": firewall.URL(),
			"api_key_ref": "secret://connectors/fw", "commit_admin": paloaltotest.Administrator, "inspection_rule": rule}}, http.StatusCreated), &target); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(post(lab.token, "/api/v1/ordered-rollouts", "create", map[string]any{"name": "inspected shop",
		"identity_id": lab.identityID, "overlap_hours": 0, "stages": []map[string]any{
			{"mode": "beside", "destinations": []map[string]any{{"target_id": target.ID, "copy_key": true}}},
			{"mode": "serve", "destinations": []map[string]any{{"target_id": lab.target.ID}}}}}, http.StatusCreated), &created); err != nil {
		t.Fatal(err)
	}
	latest := func() orderedrollout.Run {
		t.Helper()
		rows, err := lab.store.ListOrderedRolloutRuns(t.Context(), lab.tenant, created.ID, false, 1)
		if err != nil || len(rows) != 1 {
			t.Fatalf("runs = %d, %v", len(rows), err)
		}
		var run orderedrollout.Run
		if err := json.Unmarshal(rows[0].State, &run); err != nil {
			t.Fatal(err)
		}
		return run
	}
	drive := func(what string, wanted func(orderedrollout.Run) bool) orderedrollout.Run {
		t.Helper()
		for range 80 {
			if err := lab.srv.RunOrderedRolloutsOnce(t.Context()); err != nil {
				t.Fatalf("sweep: %v", err)
			}
			if run := latest(); wanted(run) {
				return run
			}
			web.pass(t, http.DefaultClient)
			edge.pass(t, firewall.Client())
		}
		run := latest()
		for key, job := range run.Jobs {
			t.Logf("%s: %+v", key, *job)
		}
		t.Fatalf("%s: at %s %s %q", what, run.Step, run.Status, run.Why)
		return run
	}
	post(lab.token, "/api/v1/ordered-rollouts/"+created.ID+"/runs", "first", map[string]any{"reason": "first"}, http.StatusAccepted)
	for range 300 {
		if _, err := lab.srv.outbox.DispatchOneScoped(t.Context(), lab.srv.obHandler, rolloutRenewScope()); err != nil {
			t.Fatal(err)
		}
		if rows, err := lab.store.ListOrderedRolloutRuns(t.Context(), lab.tenant, created.ID, true, 1); err != nil {
			t.Fatal(err)
		} else if len(rows) == 1 {
			break
		}
		pauseBriefly()
	}
	stopped := drive("the check refuses", func(run orderedrollout.Run) bool { return run.Status == orderedrollout.StatusStopped })
	units := stopped.Jobs[orderedrollout.JobKey(target.ID, orderedrollout.PhaseCheck)].Units
	if len(units) != 1 {
		t.Fatalf("units = %+v", units)
	}
	t.Logf("stopped at %s: %s", stopped.Step, stopped.Why)
	post(lab.token, "/api/v1/ordered-rollout-runs/"+stopped.ID+"/leave-out", "leave", map[string]any{"destination_id": target.ID,
		"unit_id": units[0].ID, "reason": "this firewall goes back to its vendor and must not have the new key"}, http.StatusOK)

	run := drive("after the firewall was left out", func(run orderedrollout.Run) bool {
		return run.Step == orderedrollout.StepOverlap || run.Step.Over() || run.Status == orderedrollout.StatusStopped
	})
	t.Logf("the run is at %s %s; left out %+v", run.Step, run.Status, run.LeftOut)
	for _, in := range firewall.Imports()[imports:] {
		t.Errorf("the firewall that was left out got an import: %s, category %s (certificate and private key)", in.Name, in.Category)
	}
	active := firewall.Active("/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys1']/rulebase/decryption/rules/entry[@name='" + rule + "']")
	if strings.Contains(active, "<member>trstctl-") {
		t.Errorf("its rule was changed: %s", active)
	}

}

// A person switches the firewall's destination off while a run is open, for example because the
// firewall is not trusted any more. For every other delivery that stops the work.
func TestServedOrderedRolloutHandsNothingToASwitchedOffDestination(t *testing.T) {
	lab := newRolloutLab(t, "ordered-off.test", true)
	const marker = "SEALEDBYTESMARKER0123456789"
	lab.start("first")
	lab.until(orderedrollout.StepKey, lab.agree)
	lab.sweep()
	claimed, err := lab.client.ClaimJobs(t.Context(), &transport.ClaimJobsRequest{Kinds: []string{agentJobKindEndpointRenew}, Limit: 1, LeaseSeconds: 60})
	if err != nil || len(claimed.Jobs) != 1 {
		t.Fatalf("claim the renewal: %v, %v", claimed, err)
	}
	job := claimed.Jobs[0]
	var intent RelayDeployIntent
	if err := json.Unmarshal(job.Payload, &intent); err != nil {
		t.Fatal(err)
	}
	signer, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	defer signer.Destroy()
	csr, err := crypto.CreateCertificateRequest(crypto.CertificateRequestTemplate{CommonName: intent.SubjectCommonName, DNSNames: intent.SubjectDNSNames}, signer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lab.client.SignJobCSR(t.Context(), &transport.SignJobCSRRequest{JobID: job.JobID, Attempt: job.Attempt, CSRDER: csr,
		KeyCopies: []transport.SealedKeyCopy{{DestinationID: lab.firewall.ID, AgentID: intent.Rollout.Recipients[0].AgentID,
			Sealed: json.RawMessage(`{"sealed":"` + marker + `"}`)}}}); !transport.RolloutHeld(err) {
		t.Fatalf("sign before the switch = %v, want held", err)
	}

	code, body := secretsReqKey(t, lab.servedHarness, http.MethodPut, "/api/v1/connectors/targets/"+lab.firewall.ID, lab.token, "off",
		map[string]any{"name": lab.firewall.Name, "connector": lab.firewall.Type, "config": lab.firewall.Config, "enabled": false})
	if code != http.StatusOK || !strings.Contains(string(body), `"enabled":false`) {
		t.Fatalf("switch the destination off = %d %s", code, body)
	}
	lab.sweep()
	given, err := lab.client.ClaimJobs(t.Context(), &transport.ClaimJobsRequest{Kinds: []string{orderedrollout.JobStep}, Limit: 4, LeaseSeconds: 60})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("run at %s %s %q; %d jobs handed out", lab.run().Step, lab.run().Status, lab.run().Why, len(given.Jobs))
	for _, j := range given.Jobs {
		var step orderedrollout.StepPayload
		if err := json.Unmarshal(j.Payload, &step); err != nil {
			t.Fatal(err)
		}
		if step.Target.TargetID == lab.firewall.ID && strings.Contains(string(step.SealedKey), marker) {
			t.Errorf("the destination %s is switched off, and its agent is handed the step %q with the sealed private key", step.Target.TargetName, step.Ref.Phase)
		}
	}
	if run := lab.run(); run.Status != orderedrollout.StatusStopped || !strings.Contains(run.Why, "switched off") {
		t.Errorf("the run does not say why it waits: %s %s %q", run.Step, run.Status, run.Why)
	}

	// Switched on again, the run goes on where it stopped.
	code, body = secretsReqKey(t, lab.servedHarness, http.MethodPut, "/api/v1/connectors/targets/"+lab.firewall.ID, lab.token, "on",
		map[string]any{"name": lab.firewall.Name, "connector": lab.firewall.Type, "config": lab.firewall.Config, "enabled": true})
	if code != http.StatusOK {
		t.Fatalf("switch the destination on = %d %s", code, body)
	}
	code, body = secretsReqKey(t, lab.servedHarness, http.MethodPost, "/api/v1/ordered-rollout-runs/"+lab.run().ID+"/retry", lab.token, "on-again", map[string]any{})
	if code != http.StatusOK {
		t.Fatalf("retry = %d %s", code, body)
	}
	lab.until(orderedrollout.StepSwitch, lab.agree)
	if run := lab.run(); run.Step != orderedrollout.StepSwitch {
		t.Fatalf("after switching on: %s %s %q", run.Step, run.Status, run.Why)
	}
}

// The sealed copy of a key travels to its agent and stays nowhere: not in the job
// on the queue, which backups of the database hold.
func TestServedOrderedRolloutKeepsNoSealedCopyOnTheQueue(t *testing.T) {
	lab := newRolloutLab(t, "ordered-queue.test", true)
	const marker = "SEALEDBYTESMARKER0123456789"
	lab.start("first")
	lab.until(orderedrollout.StepKey, lab.agree)
	lab.sweep()
	lab.signWithSealedCopy(marker)
	lab.sweep()
	var queued int
	held := func() int {
		if err := lab.store.WithTenant(t.Context(), lab.tenant, func(tx pgx.Tx) error {
			return tx.QueryRow(t.Context(), `SELECT count(*) FROM outbox WHERE tenant_id = $1 AND position($2 in convert_from(payload, 'UTF8')) > 0`,
				lab.tenant, marker).Scan(&queued)
		}); err != nil {
			t.Fatal(err)
		}
		return queued
	}
	if n := held(); n != 0 {
		t.Fatalf("%d jobs on the queue hold the sealed copy before an agent took one", n)
	}
	handed := false
	lab.until(orderedrollout.StepSwitch, func(kind string, payload []byte) orderedrollout.Report {
		handed = handed || strings.Contains(string(payload), marker)
		return lab.agree(kind, payload)
	})
	if !handed {
		t.Fatal("the agent of the destination was not handed the sealed copy")
	}
	if n := held(); n != 0 {
		t.Fatalf("%d jobs on the queue still hold the sealed copy", n)
	}
}

// signWithSealedCopy takes the renewal of the key home and sends its request
// with one sealed copy for the firewall.
func (l *rolloutLab) signWithSealedCopy(marker string) {
	l.t.Helper()
	claimed, err := l.client.ClaimJobs(l.t.Context(), &transport.ClaimJobsRequest{Kinds: []string{agentJobKindEndpointRenew}, Limit: 1, LeaseSeconds: 60})
	if err != nil || len(claimed.Jobs) != 1 {
		l.t.Fatalf("claim the renewal: %v, %v", claimed, err)
	}
	var intent RelayDeployIntent
	if err := json.Unmarshal(claimed.Jobs[0].Payload, &intent); err != nil {
		l.t.Fatal(err)
	}
	signer, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		l.t.Fatal(err)
	}
	defer signer.Destroy()
	csr, err := crypto.CreateCertificateRequest(crypto.CertificateRequestTemplate{CommonName: intent.SubjectCommonName, DNSNames: intent.SubjectDNSNames}, signer)
	if err != nil {
		l.t.Fatal(err)
	}
	if _, err := l.client.SignJobCSR(l.t.Context(), &transport.SignJobCSRRequest{JobID: claimed.Jobs[0].JobID, Attempt: claimed.Jobs[0].Attempt, CSRDER: csr,
		KeyCopies: []transport.SealedKeyCopy{{DestinationID: l.firewall.ID, AgentID: intent.Rollout.Recipients[0].AgentID,
			Sealed: json.RawMessage(`{"sealed":"` + marker + `"}`)}}}); !transport.RolloutHeld(err) {
		l.t.Fatalf("sign before the switch = %v, want held", err)
	}
}
