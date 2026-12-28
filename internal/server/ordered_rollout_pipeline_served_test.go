// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package server

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	agentcore "trstctl.com/trstctl/internal/agent"
	agentrelay "trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/connector/paloalto"
	"trstctl.com/trstctl/internal/connector/paloalto/paloaltotest"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/crypto/tlsprobe"
	"trstctl.com/trstctl/internal/orderedrollout"
)

// pipelineAgent is an agent of the pipeline as the shipped program assembles it:
// its identity, its state folder and the served channel.
type pipelineAgent struct {
	*servedHostRelayChannel
	ca      []byte
	roles   []string
	state   *agentrelay.HostRollbackStore
	profile connector.LocalOpsConfig
}

func (a pipelineAgent) RolloutIdentity() *mtls.AgentIdentity { return a.identity.Identity() }
func (a pipelineAgent) AgentCABundle() ([]byte, error)       { return a.ca, nil }

func (a pipelineAgent) SignJobCSRWithKeyCopies(ctx context.Context, jobID int64, attempt int, csrDER []byte,
	copies []transport.SealedKeyCopy, proof *transport.HeldKeyProof,
) ([]byte, []byte, string, error) {
	resp, err := a.client.SignJobCSR(ctx, &transport.SignJobCSRRequest{JobID: jobID, Attempt: attempt, CSRDER: csrDER, KeyCopies: copies, HeldKeyProof: proof})
	if err != nil {
		return nil, nil, "", err
	}
	return resp.CertificatePEM, resp.ChainPEM, resp.Fingerprint, nil
}

func (a pipelineAgent) pass(t *testing.T, client *http.Client) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	if _, err := agentrelay.RunOnceWithRoles(ctx, a, client, a.profile, nil, nil, a.state, a.roles, 4, 60); err != nil {
		t.Fatalf("agent pass: %v", err)
	}
}

func joinPipeline(t *testing.T, h *roleHarness, identity *agentcore.Agent, client *transport.AgentClient, role string) pipelineAgent {
	t.Helper()
	return pipelineAgent{servedHostRelayChannel: &servedHostRelayChannel{client: client, identity: identity},
		ca: h.srv.AgentCACertPEM(), roles: []string{role}}
}

// One web server behind a firewall that inspects it, with the programs that the
// agents run: a renewal goes through the order until the old certificate is gone,
// and a commit that fails leaves the old certificate in service everywhere.
func TestServedOrderedRolloutPipelineWithAFirewall(t *testing.T) {
	defer agentrelay.AllowProfileOwnerForTest(uint32(os.Getuid()))() // #nosec G115 -- a user id is not negative
	const rule = "inbound-web"
	const name = "ordered-pipeline.test"
	lab := newHealingHost(t, name, "720h", nil, func(d *Deps) { d.EnableSecretsAPI = true })
	lab.issueFirst()
	old := lab.served()

	// The relay beside the firewall, enrolled and present.
	relayIdentity := enrollAgentWithRoles(t, lab.servedHarness, "edge-relay", lab.serverName, []string{mtls.AgentRoleNetwork})
	creds, err := relayIdentity.Credentials()
	if err != nil {
		t.Fatal(err)
	}
	conn, err := transport.Dial(lab.channelAddr, creds)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	edge := joinPipeline(t, lab.roleHarness, relayIdentity, transport.NewAgentClient(conn), mtls.AgentRoleNetwork)
	if _, err := edge.client.Heartbeat(t.Context(), &transport.HeartbeatRequest{AgentID: "edge-relay", Version: "pipeline", Status: "active"}); err != nil {
		t.Fatal(err)
	}
	if edge.state, err = agentrelay.NewHostRollbackStore(filepath.Join(lab.root, "relay-state"), lab.tenant); err != nil {
		t.Fatal(err)
	}

	apiKey := []byte("pipeline-api-key")
	firewall := paloaltotest.New(apiKey)
	t.Cleanup(firewall.Close)
	// The server's host allows the copy of the key to that relay.
	receiver, err := edge.state.ReceiverKey()
	if err != nil {
		t.Fatal(err)
	}
	pin := crypto.KeyCopyReceiverPin(receiver.Public().DER)
	receiver.Destroy()
	profilePath := filepath.Join(t.TempDir(), "host-profile.json")
	grants := []agentrelay.KeyCopyGrant{{CertificateNames: []string{name},
		Device: strings.TrimPrefix(firewall.URL(), "http://"), Receivers: []agentrelay.KeyCopyReceiver{{Agent: "edge-relay", Pin: pin}}}}
	raw, err := json.Marshal(agentrelay.HostProfile{AllowedRoots: []string{lab.root},
		Actions: []agentrelay.HostAction{{LogicalName: "nginx", Command: regularHostCommand(t, "/usr/bin/true"), PassArgs: true}}, KeyCopies: grants})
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

	// The firewall as its administrator set it up: the certificate that the
	// server has, in an inbound inspection rule, with the server behind it.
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
	if err := firewall.AddRule(paloaltotest.Administrator, paloaltotest.Rule{Name: rule, Destination: []string{"127.0.0.1"},
		Certificates: []string{"by-hand"}, LogSuccess: true}); err != nil {
		t.Fatal(err)
	}
	proxy, through, err := firewall.StartTraffic("127.0.0.1:0", lab.address, "vsys1", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(proxy.Close)

	post := func(path, key string, body any, want int) []byte {
		t.Helper()
		code, out := secretsReqKey(t, lab.servedHarness, http.MethodPost, path, lab.token, key, body)
		if code != want {
			t.Fatalf("POST %s = %d %s", path, code, out)
		}
		return out
	}
	// The person who saves the key and the destination, over the API.
	secrets := seedScopedToken(t, lab.store, lab.tenant, "secrets:read", "secrets:write", "connectors:read", "connectors:write", "egress:private")
	if code, out := secretsReqKey(t, lab.servedHarness, http.MethodPost, "/api/v1/secrets/store", secrets, "fw-key",
		map[string]any{"name": "connectors/fw", "value": string(apiKey)}); code != http.StatusCreated {
		t.Fatalf("save the API key = %d %s", code, out)
	}
	code, out := secretsReqKey(t, lab.servedHarness, http.MethodPost, "/api/v1/connectors/targets", secrets, "fw-target",
		map[string]any{"name": "fw/edge", "connector": "paloalto", "config": map[string]any{
			"required_agent_id": agentRowID(lab.tenant, "edge-relay"), "endpoint": firewall.URL(),
			"api_key_ref": "secret://connectors/fw", "commit_admin": paloaltotest.Administrator, "inspection_rule": rule}})
	var target struct {
		ID string `json:"id"`
	}
	if code != http.StatusCreated || json.Unmarshal(out, &target) != nil {
		t.Fatalf("save the firewall = %d %s", code, out)
	}
	order := map[string]any{"name": "inspected shop",
		"identity_id": lab.identityID, "overlap_hours": 0,
		"observe": map[string]any{"agent_id": agentRowID(lab.tenant, "edge-relay"), "address": through, "server_name": name},
		"stages": []map[string]any{
			{"mode": "beside", "destinations": []map[string]any{{"target_id": target.ID, "copy_key": true}}},
			{"mode": "serve", "destinations": []map[string]any{{"target_id": lab.target.ID}}}},
	}
	// The preview says what the server's administrator has to allow, with the
	// device that the relay will name.
	var preview, withheld struct {
		HostPermissions []struct{ Agent, Device, Entry, Why string } `json:"host_permissions"`
	}
	entry := orderedrollout.KeyCopyEntry([]string{name}, strings.TrimPrefix(firewall.URL(), "http://"), "edge-relay", "")
	reader := seedScopedToken(t, lab.store, lab.tenant, "connectors:read", "certs:read", "agents:read")
	code, out = secretsReqKey(t, lab.servedHarness, http.MethodPost, "/api/v1/ordered-rollouts/preview", reader, "", order)
	if err := json.Unmarshal(out, &preview); code != http.StatusOK || err != nil ||
		len(preview.HostPermissions) != 1 || preview.HostPermissions[0].Entry != entry {
		t.Fatalf("preview = %d %s, %v; want %s", code, out, err, entry)
	}
	// The entry names the agent, so whoever may not read agents gets the device and the reason.
	reader = seedScopedToken(t, lab.store, lab.tenant, "connectors:read", "certs:read")
	code, out = secretsReqKey(t, lab.servedHarness, http.MethodPost, "/api/v1/ordered-rollouts/preview", reader, "", order)
	if err := json.Unmarshal(out, &withheld); code != http.StatusOK || err != nil || len(withheld.HostPermissions) != 1 ||
		withheld.HostPermissions[0].Device == "" || withheld.HostPermissions[0].Agent+withheld.HostPermissions[0].Entry != "" ||
		!strings.Contains(withheld.HostPermissions[0].Why, "agents:read") {
		t.Fatalf("the preview without agents:read = %d %+v, %v", code, withheld, err)
	}
	var created struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(post("/api/v1/ordered-rollouts", "pipeline-create", order, http.StatusCreated), &created); err != nil {
		t.Fatal(err)
	}

	// A client's connection, through the firewall: it has to work at every moment.
	visit := func(when string) string {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		observed, err := tlsprobe.Probe(ctx, through, tlsprobe.WithServerName(name))
		if err != nil {
			t.Fatalf("%s: a client gets no connection through the firewall: %v", when, err)
		}
		info, err := certinfo.Inspect(observed.PeerCertificates[0])
		if err != nil {
			t.Fatal(err)
		}
		return info.SHA256Fingerprint
	}
	inRule := func() []string {
		var names []string
		active := firewall.Active("/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys1']/rulebase/decryption/rules/entry[@name='" + rule + "']")
		for _, part := range strings.Split(active, "<member>")[1:] {
			member, _, _ := strings.Cut(part, "</member>")
			if member == "by-hand" || strings.HasPrefix(member, "trstctl-") {
				names = append(names, member)
			}
		}
		return names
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
	start := func(key string) {
		t.Helper()
		post("/api/v1/ordered-rollouts/"+created.ID+"/runs", key, map[string]any{"reason": key}, http.StatusAccepted)
		for range 300 {
			if _, err := lab.srv.outbox.DispatchOneScoped(t.Context(), lab.srv.obHandler, rolloutRenewScope()); err != nil {
				t.Fatal(err)
			}
			if rows, err := lab.store.ListOrderedRolloutRuns(t.Context(), lab.tenant, created.ID, true, 1); err != nil {
				t.Fatal(err)
			} else if len(rows) == 1 {
				return
			}
			pauseBriefly()
		}
		t.Fatalf("no run started; identity %s", lab.status())
	}
	// drive moves the control plane and both agents until the run is as wanted.
	drive := func(what string, wanted func(orderedrollout.Run) bool) orderedrollout.Run {
		t.Helper()
		for range 80 {
			if err := lab.srv.RunOrderedRolloutsOnce(t.Context()); err != nil {
				t.Fatalf("sweep: %v", err)
			}
			run := latest()
			if wanted(run) {
				return run
			}
			web.pass(t, http.DefaultClient)
			edge.pass(t, firewall.Client())
			visit(string(run.Step))
		}
		run := latest()
		for key, job := range run.Jobs {
			t.Logf("%s: %+v", key, *job)
		}
		t.Logf("web %s %q %v; relay %s %q %v", web.lastOutcome, web.lastDetail, web.lastReportErr, edge.lastOutcome, edge.lastDetail, edge.lastRedeemErr)
		t.Fatalf("%s: at %s %s %q", what, run.Step, run.Status, run.Why)
		return run
	}

	// A commit that fails: the old certificate stays in service and inspected.
	firewall.FailCommitJobs(1)
	start("first")
	failed := drive("a failed commit", func(run orderedrollout.Run) bool {
		job := run.Jobs[orderedrollout.JobKey(target.ID, orderedrollout.PhaseAdd)]
		return job != nil && job.Attempts > 0
	})
	if failed.Step != orderedrollout.StepAdd || lab.served() != old || visit("after the failed commit") != old || !slices.Equal(inRule(), []string{"by-hand"}) {
		t.Fatalf("after a failed commit: %s %q, server %s, rule %v", failed.Step, failed.Why, lab.served(), inRule())
	}
	post("/api/v1/ordered-rollout-runs/"+failed.ID+"/take-back", "take-back", map[string]any{"reason": "the commit failed"}, http.StatusOK)
	drive("take back", func(run orderedrollout.Run) bool { return run.Step == orderedrollout.StepUndone && run.Cleaned })
	if lab.served() != old || !slices.Equal(inRule(), []string{"by-hand"}) {
		t.Fatalf("after taking back: server %s, rule %v", lab.served(), inRule())
	}

	// The next run goes through to the removal of the old certificate.
	start("second")
	done := drive("the renewal", func(run orderedrollout.Run) bool { return run.Step == orderedrollout.StepDone && run.Cleaned })
	now := visit("after the run")
	if now == old || now != done.New.Fingerprint || lab.served() != now || lab.status() != "deployed" {
		t.Fatalf("serving %s through and %s at the server, identity %s", now, lab.served(), lab.status())
	}
	if rules := inRule(); len(rules) != 1 || !strings.HasPrefix(rules[0], "trstctl-") {
		t.Fatalf("the rule holds %v, want the new certificate alone", rules)
	}
	for _, entry := range firewall.Logs() {
		if entry.Error != "" {
			t.Errorf("a session was not inspected: %s %s", entry.At.Format(time.TimeOnly), entry.Error)
		}
	}
}
