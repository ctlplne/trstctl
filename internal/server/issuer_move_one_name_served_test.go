// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/agent/discovery"
	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/custody"
	"trstctl.com/trstctl/internal/orchestrator"
)

// Two forests serve one DNS name on two hosts, each with a certificate of its own authority. One
// managed identity carries a name, so the first move takes it. The second server is not moved: the
// review says so and names the step, and that step works. The list of the scan and the list of the
// move name the same key file.
func TestServedTheSecondServerOfOneNameIsAddedByHand(t *testing.T) {
	h := newRoleHarnessWithDeps(t, []string{mtls.AgentRoleHost}, []string{agentJobKindEndpointRenew}, withIsolatedTenant)
	ctx := t.Context()
	operator := seedScopedTokenSubject(t, h.store, h.tenant, "name-operator", "identities:read", "identities:write", "certs:issue", "certs:read",
		"connectors:read", "connectors:write", "owners:read", "owners:write", "profiles:read", "discovery:read", "lifecycle:read", "issuers:read", "secrets:read")
	seq := 0
	call := func(method, path string, input any, want int, out any) {
		t.Helper()
		seq++
		status, body := secretsReqKey(t, h.servedHarness, method, path, operator, "one-name-"+strconv.Itoa(seq), input)
		if status != want {
			t.Fatalf("%s %s: HTTP %d, want %d: %s", method, path, status, want, body)
		}
		if out != nil {
			if err := json.Unmarshal(body, out); err != nil {
				t.Fatalf("decode %s: %v", body, err)
			}
		}
	}
	second := enrollAgentWithRoles(t, h.servedHarness, "forest-b-web", h.serverName, []string{mtls.AgentRoleHost})
	credentials, err := second.Credentials()
	if err != nil {
		t.Fatal(err)
	}
	conn, err := transport.Dial(h.channelAddr, credentials)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	const name = "intranet.corp.test"
	const certPath, keyPath = "/srv/tls/intranet.crt", "/srv/tls/intranet.key"
	hosts := []struct {
		client   *transport.AgentClient
		identity *mtls.AgentIdentity
		agent    string
		issuer   string
	}{
		{h.client, h.identity.Identity(), registeredRoleAgentID(t, h), "CN=Forest A CA"},
		{transport.NewAgentClient(conn), second.Identity(), agentRowID(h.tenant, "forest-b-web"), "CN=Forest B CA"},
	}
	for i, host := range hosts {
		if _, err := host.client.Heartbeat(ctx, &transport.HeartbeatRequest{AgentID: host.identity.CommonName(), Version: "test", Status: "active"}); err != nil {
			t.Fatal(err)
		}
		spki := crypto.SHA256Hex([]byte("key-" + strconv.Itoa(i)))
		reports := map[string]transport.InventoryFinding{
			discovery.SourceFilesystem: {Kind: "x509_certificate", Ref: certPath, Provenance: "filesystem:" + certPath,
				Fingerprint: crypto.SHA256Hex([]byte("certificate-" + strconv.Itoa(i))), Metadata: map[string]string{
					"subject": "CN=" + name, "issuer": host.issuer, "serial": "0" + strconv.Itoa(i+1), "key_algorithm": "ECDSA",
					"not_after": time.Now().Add(90 * 24 * time.Hour).UTC().Format(time.RFC3339), discovery.MetadataSPKI: spki,
					"sans": `["` + name + `"]`, "is_ca": "false"}},
			discovery.SourcePrivateKey: {Kind: discovery.FindingKindPrivateKey, Ref: keyPath, Provenance: "private-key:" + keyPath, Fingerprint: spki,
				Metadata: map[string]string{"material_class": "private-key", "key_algorithm": "ECDSA"}},
		}
		for kind, finding := range reports {
			if out, err := host.client.ReportInventory(ctx, &transport.InventoryRequest{SourceKind: kind, Findings: []transport.InventoryFinding{finding}}); err != nil || out.Recorded != 1 {
				t.Fatalf("report %s: %+v %v", kind, out, err)
			}
		}
	}

	var scanned struct {
		Items []struct {
			Kind string `json:"kind"`
			Ref  string `json:"ref"`
		} `json:"items"`
	}
	call(http.MethodGet, "/api/v1/discovery/findings?kind="+discovery.FindingKindPrivateKey, nil, http.StatusOK, &scanned)
	if len(scanned.Items) != 2 || scanned.Items[0].Ref != keyPath {
		t.Fatalf("the scan's list: %+v", scanned)
	}

	var owner struct {
		ID string `json:"id"`
	}
	call(http.MethodPost, "/api/v1/owners", map[string]any{"kind": "workload", "name": "intranet"}, http.StatusCreated, &owner)
	config := func(agent string) map[string]any {
		return map[string]any{"executor": "agent", "required_agent_role": "host", "required_agent_id": agent, "profile": "default",
			"cert_path": certPath, "key_path": keyPath, "verify_address": "127.0.0.1:1443", "verify_server_name": name}
	}
	// install plays one enrolled host for the installation that is queued for it.
	install := func(i int) {
		t.Helper()
		for {
			dispatched, err := h.srv.outbox.DispatchOneScoped(ctx, h.srv.obHandler, orchestrator.DestinationScope{IncludePrefixes: []string{"ca.issue"}})
			if err != nil {
				t.Fatalf("dispatch: %v", err)
			}
			if !dispatched {
				break
			}
		}
		claimed, err := hosts[i].client.ClaimJobs(ctx, &transport.ClaimJobsRequest{Kinds: []string{agentJobKindEndpointRenew}, Limit: 5, LeaseSeconds: 300})
		if err != nil || len(claimed.Jobs) != 1 {
			t.Fatalf("host %d claimed %+v jobs: %v", i, claimed, err)
		}
		job := claimed.Jobs[0]
		key, err := crypto.GenerateHostSubjectKey(name, []string{name})
		if err != nil {
			t.Fatal(err)
		}
		defer key.Destroy()
		signed, err := hosts[i].client.SignJobCSR(ctx, &transport.SignJobCSRRequest{JobID: job.JobID, Attempt: job.Attempt, CSRDER: key.CSRDER})
		if err != nil {
			t.Fatal(err)
		}
		identity := hosts[i].identity
		detail, digest := "installed and checked", ""
		if i == 0 {
			detail, digest = simulatedHostVerification(t, h, job, signed.Fingerprint, transport.JobOutcomeVerified)
		}
		report, err := transport.SignedReportWithCustody(identity, identity.TenantID(), identity.CommonName(), job.JobID, job.Attempt,
			transport.JobOutcomeExecuted, detail, digest, signed.Fingerprint,
			custody.Record{Origin: custody.OriginHostAgent, Storage: custody.StorageFile, Exportable: custody.Exportable, GeneratedBy: identity.CommonName()},
			time.Now().UTC().Unix())
		if err != nil {
			t.Fatal(err)
		}
		if result, err := hosts[i].client.ReportJobResult(ctx, report); err != nil || !result.Accepted {
			t.Fatalf("report: %+v %v", result, err)
		}
	}

	type review struct {
		Movable int    `json:"movable"`
		Digest  string `json:"digest"`
		Items   []struct {
			Key     string `json:"key"`
			KeyPath string `json:"key_path"`
			Reason  string `json:"reason"`
		} `json:"items"`
	}
	request := func(i int) (map[string]any, review) {
		t.Helper()
		var list review
		call(http.MethodGet, "/api/v1/lifecycle/issuer-moves/sites?issuer="+url.QueryEscape(hosts[i].issuer), nil, http.StatusOK, &list)
		if len(list.Items) != 1 || list.Items[0].KeyPath != scanned.Items[i].Ref {
			t.Fatalf("the move's list of host %d does not name the scan's key file: %+v %+v", i, list.Items, scanned.Items)
		}
		body := map[string]any{"issuer": hosts[i].issuer, "to_issuer": map[string]any{"source": "platform", "id": "trstctl-issuing-ca"},
			"owner_id": owner.ID, "connector": "nginx", "reason": "one estate",
			"sites": []map[string]any{{"key": list.Items[0].Key, "confirmed": true, "verify_address": "127.0.0.1:1443"}}}
		var reviewed review
		call(http.MethodPost, "/api/v1/lifecycle/issuer-moves/preview", body, http.StatusOK, &reviewed)
		return body, reviewed
	}
	first, reviewed := request(0)
	if reviewed.Movable != 1 {
		t.Fatalf("first server: %+v", reviewed)
	}
	first["preview_digest"] = reviewed.Digest
	var moved struct {
		Sites []struct {
			IdentityID string `json:"identity_id"`
		} `json:"sites"`
	}
	call(http.MethodPost, "/api/v1/lifecycle/issuer-moves", first, http.StatusCreated, &moved)
	install(0)
	identity := moved.Sites[0].IdentityID

	_, reviewed = request(1)
	if reviewed.Movable != 0 || len(reviewed.Items) != 1 || !strings.Contains(reviewed.Items[0].Reason, "add a server there") {
		t.Fatalf("second server: %+v", reviewed)
	}
	// The step that the review names: a destination for the second host, then another server.
	var target struct {
		ID string `json:"id"`
	}
	call(http.MethodPost, "/api/v1/connectors/targets", map[string]any{"name": name + " in forest B", "connector": "nginx", "enabled": true,
		"config": config(hosts[1].agent)}, http.StatusCreated, &target)
	// The host's own certificate file is there already; the person says that it is theirs.
	binding := map[string]any{"confirmed_certificate_sha256": crypto.SHA256Hex([]byte("certificate-1")), "owner_id": owner.ID, "identity_name": name, "target_id": target.ID, "pool_identity_id": identity,
		"issuer": map[string]any{"source": "platform", "id": "trstctl-issuing-ca"}, "reason": "second server of the name"}
	var preview struct {
		Fingerprint string `json:"request_fingerprint"`
	}
	call(http.MethodPost, "/api/v1/lifecycle/endpoint-bindings/preview", binding, http.StatusOK, &preview)
	binding["preview_fingerprint"] = preview.Fingerprint
	call(http.MethodPost, "/api/v1/lifecycle/endpoint-bindings", binding, http.StatusCreated, nil)
	install(1)
}
