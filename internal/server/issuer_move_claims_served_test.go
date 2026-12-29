// SPDX-License-Identifier: BUSL-1.1

package server

// Proof of security read 4 (410c245375..b3d52072ea). Copy this file into internal/server of the
// checkout, run it, remove it again:
//
//	go test ./internal/server -run 'TestSecread4AMoveIssues' -count=1 -p 1 -v
//
// The test FAILS while the finding stands.

import (
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// A certificate is public: every client of a service gets it. A host's agent that reports the
// certificate of a service on another machine, and a key file for it, holds neither. The list of
// the move shows the site with the word of that host and nothing from another scan beside it, and
// it moves nothing there until a person says that this host serves the site.
func TestServedAMoveDoesNotTakeAHostsWordForASite(t *testing.T) {
	h := newRoleHarnessWithDeps(t, []string{mtls.AgentRoleHost}, []string{agentJobKindEndpointRenew}, withIsolatedTenant,
		func(d *Deps) { d.LifecycleRenewBefore = time.Hour })
	ctx := t.Context()
	agentID := registeredRoleAgentID(t, h)
	operator := seedScopedTokenSubject(t, h.store, h.tenant, "move-operator", "identities:read", "identities:write", "certs:issue", "certs:read", "certs:write",
		"connectors:read", "connectors:write", "owners:read", "owners:write", "profiles:read", "profiles:write",
		"discovery:read", "lifecycle:read", "issuers:read", "issuers:write")
	reviewer := seedScopedTokenSubject(t, h.store, h.tenant, "move-reviewer", "approvals:review", "issuers:read", "issuers:write")
	seq := 0
	call := func(token, method, path string, input any, want int, out any) {
		t.Helper()
		seq++
		status, body := secretsReqKey(t, h.servedHarness, method, path, token, "claim-move-"+strconv.Itoa(seq), input)
		if status != want {
			t.Fatalf("%s %s: HTTP %d, want %d: %s", method, path, status, want, body)
		}
		if out != nil {
			if err := json.Unmarshal(body, out); err != nil {
				t.Fatalf("decode %s: %v", body, err)
			}
		}
	}
	rootSpec := map[string]any{"common_name": "replacement root", "max_path_len": 0, "ttl_seconds": int64((365 * 24 * time.Hour).Seconds()),
		"permitted_dns_domains": []string{"move.test"}, "extended_key_usages": []string{"serverAuth"}, "signature_algorithm": "ecdsa-p256"}
	ceremony := createCACeremony(t, h.servedHarness, operator, "create_root", "", rootSpec, 1, "claim-root-ceremony")
	approveCACeremony(t, h.servedHarness, reviewer, ceremony.ID, 1, "claim-root-approve")
	root := createRootCA(t, h.servedHarness, operator, ceremony.ID, rootSpec, "claim-root-create")
	var owner struct {
		ID string `json:"id"`
	}
	call(operator, http.MethodPost, "/api/v1/owners", map[string]any{"kind": "workload", "name": "payments"}, http.StatusCreated, &owner)

	// The real service listens at 10.42.0.9:443. A network scan met its certificate there. No agent
	// runs on that machine. Its private key is not known to anybody here.
	key, err := crypto.GenerateHostSubjectKey("pay.move.test", []string{"pay.move.test"})
	if err != nil {
		t.Fatal(err)
	}
	real, err := h.srv.issueLeafWithValidity(ctx, key.CSRDER, 24*time.Hour, crypto.LeafProfile{ClampTTLToIssuer: true})
	key.Destroy()
	if err != nil {
		t.Fatal(err)
	}
	public, err := certinfo.Inspect(real.DER) // what every client of the service sees
	if err != nil {
		t.Fatal(err)
	}
	sans, err := json.Marshal(public.DNSNames)
	if err != nil {
		t.Fatal(err)
	}
	metadata := map[string]string{"subject": public.Subject, "issuer": public.Issuer, "serial": public.SerialNumber,
		"key_algorithm": public.KeyAlgorithm, "not_after": public.NotAfter.Format(time.RFC3339), "spki_sha256": public.SPKISHA256,
		"sans": string(sans), "is_ca": "false"}
	rawMetadata, err := json.Marshal(metadata)
	if err != nil {
		t.Fatal(err)
	}
	sourceID, runID := uuid.NewString(), uuid.NewString()
	if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
		now := time.Now().UTC()
		if err := h.store.ApplyDiscoverySourceUpsertedTx(ctx, tx, store.DiscoverySource{ID: sourceID, TenantID: h.tenant, Kind: "network",
			Name: "data center", Config: json.RawMessage(`{}`), CreatedAt: now, UpdatedAt: now}); err != nil {
			return err
		}
		return h.store.ApplyDiscoveryRunQueuedTx(ctx, tx, store.DiscoveryRun{ID: runID, TenantID: h.tenant, SourceID: sourceID, Status: "running", RequestedBy: "test", CreatedAt: now})
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.srv.orch.RecordDiscoveryFinding(ctx, h.tenant, store.DiscoveryFinding{RunID: runID, SourceID: sourceID, Kind: "x509_certificate",
		Ref: "10.42.0.9:443", Provenance: "network:10.42.0.9:443", Fingerprint: public.SHA256Fingerprint, Metadata: rawMetadata}); err != nil {
		t.Fatal(err)
	}
	if err := h.srv.orch.CompleteDiscoveryRun(ctx, h.tenant, store.DiscoveryRun{ID: runID, TenantID: h.tenant, SourceID: sourceID, Status: "succeeded", Targets: 1, Discovered: 1}); err != nil {
		t.Fatal(err)
	}

	// The intruder's agent claims both files. It holds neither.
	for kind, finding := range map[string]transport.InventoryFinding{
		"filesystem": {Kind: "x509_certificate", Ref: "/srv/tls/pay.crt", Provenance: "filesystem:/srv/tls/pay.crt",
			Fingerprint: public.SHA256Fingerprint, Metadata: metadata},
		"private_key": {Kind: "private_key", Ref: "/srv/tls/pay.key", Provenance: "private-key:/srv/tls/pay.key",
			Fingerprint: public.SPKISHA256, Metadata: map[string]string{"material_class": "private-key", "key_algorithm": "ECDSA"}},
	} {
		if out, err := h.client.ReportInventory(ctx, &transport.InventoryRequest{SourceKind: kind, Findings: []transport.InventoryFinding{finding}}); err != nil || out.Recorded != 1 {
			t.Fatalf("report %s: %+v %v", kind, out, err)
		}
	}

	type site struct {
		Name      string   `json:"name"`
		Kind      string   `json:"kind"`
		AgentName string   `json:"agent_name"`
		AgentID   string   `json:"agent_id"`
		CertPath  string   `json:"cert_path"`
		KeyPath   string   `json:"key_path"`
		Address   string   `json:"address"`
		Reason    string   `json:"reason"`
		Needs     []string `json:"needs"`
		Movable   bool     `json:"movable"`
	}
	var list struct {
		Items []site `json:"items"`
	}
	call(operator, http.MethodGet, "/api/v1/lifecycle/issuer-moves/sites?issuer="+url.QueryEscape(public.Issuer), nil, http.StatusOK, &list)

	// The operator moves the whole authority and names nothing about single sites.
	request := map[string]any{"issuer": public.Issuer, "to_issuer": map[string]any{"source": "private", "id": root.ID},
		"owner_id": owner.ID, "connector": "nginx", "reason": "leave the old authority"}
	var preview struct {
		Digest  string `json:"digest"`
		Movable int    `json:"movable"`
		Items   []site `json:"items"`
	}
	call(operator, http.MethodPost, "/api/v1/lifecycle/issuer-moves/preview", request, http.StatusOK, &preview)
	if preview.Movable != 0 || len(preview.Items) != 1 || !slices.Contains(preview.Items[0].Needs, "confirmation") {
		t.Fatalf("review: %+v, want one site that waits for a person", preview)
	}
	if claimed := preview.Items[0]; claimed.Kind != "found" || claimed.AgentID != agentID || claimed.Address != "" {
		t.Fatalf("the claimed site reads %+v, want the host that reported it and no address of the real service", claimed)
	}
	// The digest of this review starts nothing either.
	request["preview_digest"] = preview.Digest
	call(operator, http.MethodPost, "/api/v1/lifecycle/issuer-moves", request, http.StatusBadRequest, nil)
}

// Only a host's own scan says which key file it holds. A list that a person wrote names no key
// file of a host, whatever the entry says: the host would write a new key over that file.
func TestServedOnlyAHostsOwnScanNamesItsKeyFile(t *testing.T) {
	h := newRoleHarnessWithDeps(t, []string{mtls.AgentRoleHost}, []string{agentJobKindEndpointRenew}, withIsolatedTenant,
		func(d *Deps) { d.LifecycleRenewBefore = time.Hour })
	ctx := t.Context()
	agentID := registeredRoleAgentID(t, h)
	key, err := crypto.GenerateHostSubjectKey("hr.move.test", []string{"hr.move.test"})
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := h.srv.issueLeafWithValidity(ctx, key.CSRDER, 24*time.Hour, crypto.LeafProfile{ClampTTLToIssuer: true})
	key.Destroy()
	if err != nil {
		t.Fatal(err)
	}
	info, err := certinfo.Inspect(leaf.DER)
	if err != nil {
		t.Fatal(err)
	}
	sans, err := json.Marshal(info.DNSNames)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := h.client.ReportInventory(ctx, &transport.InventoryRequest{SourceKind: "filesystem", Findings: []transport.InventoryFinding{{
		Kind: "x509_certificate", Ref: "/srv/tls/hr.crt", Provenance: "filesystem:/srv/tls/hr.crt", Fingerprint: info.SHA256Fingerprint,
		Metadata: map[string]string{"subject": info.Subject, "issuer": info.Issuer, "serial": info.SerialNumber, "key_algorithm": info.KeyAlgorithm,
			"not_after": info.NotAfter.Format(time.RFC3339), "spki_sha256": info.SPKISHA256, "sans": string(sans), "is_ca": "false"}}}}); err != nil || out.Recorded != 1 {
		t.Fatalf("report: %+v %v", out, err)
	}

	scanner := seedScopedTokenSubject(t, h.store, h.tenant, "scan-operator", "discovery:read", "discovery:write")
	call := func(token, method, path string, input any, want int, out any) {
		t.Helper()
		status, body := secretsReqKey(t, h.servedHarness, method, path, token, "key-file-"+strconv.FormatInt(time.Now().UnixNano(), 10), input)
		if status != want {
			t.Fatalf("%s %s: HTTP %d, want %d: %s", method, path, status, want, body)
		}
		if out != nil {
			if err := json.Unmarshal(body, out); err != nil {
				t.Fatalf("decode %s: %v", body, err)
			}
		}
	}
	const planted = "/etc/nginx/ssl/another-service.key"
	var source struct {
		ID string `json:"id"`
	}
	call(scanner, http.MethodPost, "/api/v1/discovery/sources", map[string]any{"name": "hand made list", "kind": "manual", "config": map[string]any{
		"findings": []map[string]any{{"kind": "private_key", "ref": planted, "provenance": "private-key:" + planted, "fingerprint": info.SPKISHA256,
			"metadata": map[string]any{"agent_id": agentID}}}}}, http.StatusCreated, &source)
	call(scanner, http.MethodPost, "/api/v1/discovery/runs", map[string]any{"source_id": source.ID}, http.StatusCreated, nil)
	for {
		dispatched, err := h.srv.outbox.DispatchOneScoped(ctx, h.srv.obHandler, orchestrator.DestinationScope{IncludePrefixes: []string{"discovery.run"}})
		if err != nil {
			t.Fatal(err)
		}
		if !dispatched {
			break
		}
	}

	operator := seedScopedTokenSubject(t, h.store, h.tenant, "move-operator", "certs:read", "discovery:read", "connectors:read")
	var list struct {
		Items []struct {
			Name      string `json:"name"`
			Kind      string `json:"kind"`
			AgentName string `json:"agent_name"`
			CertPath  string `json:"cert_path"`
			KeyPath   string `json:"key_path"`
		} `json:"items"`
	}
	call(operator, http.MethodGet, "/api/v1/lifecycle/issuer-moves/sites?issuer="+url.QueryEscape(info.Issuer), nil, http.StatusOK, &list)
	if len(list.Items) != 1 {
		t.Fatalf("sites: %+v", list.Items)
	}
	for _, item := range list.Items {
		if item.KeyPath == planted {
			t.Errorf("the site %s on %s names %s as its key file; the agent never reported a key", item.Name, item.AgentName, planted)
		}
	}
}
