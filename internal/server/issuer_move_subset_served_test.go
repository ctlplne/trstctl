// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/url"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/mtls"
)

// A move that names only some sites records what each of them answered, whichever
// place it had among all the sites of the authority.
func TestServedIssuerMoveOfSomeSitesRecordsEachAnswer(t *testing.T) {
	h := newRoleHarnessWithDeps(t, []string{mtls.AgentRoleHost}, []string{agentJobKindEndpointRenew}, withIsolatedTenant)
	ctx := t.Context()
	registeredRoleAgentID(t, h) // the agent has said hello, which its inventory needs
	operator := seedScopedTokenSubject(t, h.store, h.tenant, "subset-operator", "identities:read", "identities:write", "certs:issue",
		"certs:read", "certs:write", "connectors:read", "connectors:write", "owners:read", "owners:write", "profiles:read",
		"discovery:read", "lifecycle:read", "issuers:read")
	call := func(key, method, path string, input any, want int, out any) {
		t.Helper()
		status, body := secretsReqKey(t, h.servedHarness, method, path, operator, key, input)
		if status != want {
			t.Fatalf("%s %s: HTTP %d, want %d: %s", method, path, status, want, body)
		}
		if out != nil {
			if err := json.Unmarshal(body, out); err != nil {
				t.Fatalf("decode %s: %v", body, err)
			}
		}
	}
	var owner struct {
		ID string `json:"id"`
	}
	call("subset-owner", http.MethodPost, "/api/v1/owners", map[string]any{"kind": "workload", "name": "subset platform"}, http.StatusCreated, &owner)

	var files, keys []transport.InventoryFinding
	authority := ""
	for _, name := range []string{"one.move.test", "two.move.test", "three.move.test"} {
		key, err := crypto.GenerateHostSubjectKey(name, []string{name})
		if err != nil {
			t.Fatal(err)
		}
		issued, err := h.srv.issueLeafWithValidity(ctx, key.CSRDER, 24*time.Hour, crypto.LeafProfile{ClampTTLToIssuer: true})
		key.Destroy()
		if err != nil {
			t.Fatal(err)
		}
		info, err := certinfo.Inspect(issued.DER)
		if err != nil {
			t.Fatal(err)
		}
		authority = info.Issuer
		sans, err := json.Marshal(info.DNSNames)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, transport.InventoryFinding{Kind: "x509_certificate", Ref: "/srv/tls/" + name + ".crt",
			Provenance: "filesystem:/srv/tls/" + name + ".crt", Fingerprint: info.SHA256Fingerprint, Metadata: map[string]string{
				"subject": info.Subject, "issuer": info.Issuer, "serial": info.SerialNumber, "key_algorithm": info.KeyAlgorithm,
				"not_after": info.NotAfter.Format(time.RFC3339), "spki_sha256": info.SPKISHA256, "sans": string(sans), "is_ca": "false"}})
		keys = append(keys, transport.InventoryFinding{Kind: "private_key", Ref: "/srv/tls/" + name + ".key",
			Provenance: "private-key:/srv/tls/" + name + ".key", Fingerprint: info.SPKISHA256,
			Metadata: map[string]string{"material_class": "private-key", "key_algorithm": "ECDSA"}})
		call("subset-ingest-"+name, http.MethodPost, "/api/v1/certificates", map[string]any{"owner_id": owner.ID,
			"pem": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issued.DER}))}, http.StatusCreated, nil)
	}
	for kind, findings := range map[string][]transport.InventoryFinding{"filesystem": files, "private-key": keys} {
		if out, err := h.client.ReportInventory(ctx, &transport.InventoryRequest{SourceKind: kind, Findings: findings}); err != nil || out.Recorded != 3 {
			t.Fatalf("report %s inventory: %+v %v", kind, out, err)
		}
	}

	var list struct {
		Items []struct{ Key, Name string } `json:"items"`
	}
	call("subset-list", http.MethodGet, "/api/v1/lifecycle/issuer-moves/sites?issuer="+url.QueryEscape(authority), nil, http.StatusOK, &list)
	if len(list.Items) != 3 {
		t.Fatalf("sites: %+v", list.Items)
	}
	// Only the last of the three sites moves.
	last := list.Items[2]
	request := map[string]any{"issuer": authority, "to_issuer": map[string]any{"source": "platform", "id": "trstctl-issuing-ca"},
		"owner_id": owner.ID, "connector": "nginx", "reason": "move one site",
		"sites": []map[string]any{{"key": last.Key, "confirmed": true}}}
	var preview struct {
		Digest  string `json:"digest"`
		Movable int    `json:"movable"`
	}
	call("subset-preview", http.MethodPost, "/api/v1/lifecycle/issuer-moves/preview", request, http.StatusOK, &preview)
	if preview.Movable != 1 {
		t.Fatalf("preview: %+v", preview)
	}
	request["preview_digest"] = preview.Digest
	var move struct {
		Sites []struct {
			Ordinal    int    `json:"ordinal"`
			Name       string `json:"name"`
			State      string `json:"state"`
			IdentityID string `json:"identity_id"`
		} `json:"sites"`
	}
	call("subset-start", http.MethodPost, "/api/v1/lifecycle/issuer-moves", request, http.StatusCreated, &move)
	if len(move.Sites) != 1 || move.Sites[0].Ordinal != 0 || move.Sites[0].Name != last.Name ||
		move.Sites[0].IdentityID == "" || move.Sites[0].State == "not_started" {
		t.Fatalf("the named site's answer is recorded: %+v", move.Sites)
	}
}
