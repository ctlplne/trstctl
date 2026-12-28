// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/agent/discovery"
	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/mtls"
)

// An issuer with more sites than one move holds: every one is listed, page by page, and a move
// can name any of them. TRSTCTL_MOVE_SITES measures a larger estate.
func TestServedEverySiteOfALargeIssuerCanBeListedAndMoved(t *testing.T) {
	sites := 130
	if n, err := strconv.Atoi(os.Getenv("TRSTCTL_MOVE_SITES")); err == nil {
		sites = n
	}
	h := newRoleHarnessWithDeps(t, []string{mtls.AgentRoleHost}, []string{agentJobKindEndpointRenew}, withIsolatedTenant)
	ctx := t.Context()
	operator := seedScopedTokenSubject(t, h.store, h.tenant, "many-operator", "identities:read", "identities:write", "certs:issue", "certs:read",
		"connectors:read", "connectors:write", "owners:read", "owners:write", "profiles:read", "discovery:read", "lifecycle:read", "issuers:read", "secrets:read")
	if _, err := h.client.Heartbeat(ctx, &transport.HeartbeatRequest{AgentID: h.agent, Version: "test", Status: "active"}); err != nil {
		t.Fatal(err)
	}
	const issuer = "CN=Large Estate CA"
	for start := 0; start < sites; start += agentMaxInventoryFindings {
		var files, keys []transport.InventoryFinding
		for i := start; i < min(sites, start+agentMaxInventoryFindings); i++ {
			name := fmt.Sprintf("web%05d.large.test", i)
			spki := crypto.SHA256Hex([]byte("key " + name))
			path := "/srv/tls/" + name
			files = append(files, transport.InventoryFinding{Kind: "x509_certificate", Ref: path + ".crt", Provenance: "filesystem:" + path + ".crt",
				Fingerprint: crypto.SHA256Hex([]byte("certificate " + name)), Metadata: map[string]string{"subject": "CN=" + name, "issuer": issuer,
					"serial": strconv.FormatInt(int64(i+1), 16), "key_algorithm": "ECDSA", discovery.MetadataSPKI: spki, "sans": `["` + name + `"]`,
					"not_after": time.Now().Add(90 * 24 * time.Hour).UTC().Format(time.RFC3339), "is_ca": "false"}})
			keys = append(keys, transport.InventoryFinding{Kind: discovery.FindingKindPrivateKey, Ref: path + ".key", Provenance: "private-key:" + path + ".key",
				Fingerprint: spki, Metadata: map[string]string{"material_class": "private-key", "key_algorithm": "ECDSA"}})
		}
		for kind, findings := range map[string][]transport.InventoryFinding{discovery.SourceFilesystem: files, discovery.SourcePrivateKey: keys} {
			if out, err := h.client.ReportInventory(ctx, &transport.InventoryRequest{SourceKind: kind, Findings: findings}); err != nil || out.Recorded != len(findings) {
				t.Fatalf("report %s: %+v %v", kind, out, err)
			}
		}
	}
	seq := 0
	call := func(what, method, path string, input any, want int, out any) {
		t.Helper()
		seq++
		began := time.Now()
		status, body := secretsReqKey(t, h.servedHarness, method, path, operator, "many-"+strconv.Itoa(seq), input)
		// After many reports the history index lags; the answer says to repeat with the same key.
		for status == http.StatusServiceUnavailable && time.Since(began) < 5*time.Minute {
			time.Sleep(time.Second)
			status, body = secretsReqKey(t, h.servedHarness, method, path, operator, "many-"+strconv.Itoa(seq), input)
		}
		if status != want {
			t.Fatalf("%s: HTTP %d, want %d: %.600s", what, status, want, body)
		}
		if what != "" {
			t.Logf("MEASURED %d sites: %s %s", sites, what, time.Since(began).Round(10*time.Millisecond))
		}
		if out != nil {
			if err := json.Unmarshal(body, out); err != nil {
				t.Fatalf("decode %.600s: %v", body, err)
			}
		}
	}
	type page struct {
		Items []struct {
			Key  string `json:"key"`
			Name string `json:"name"`
		} `json:"items"`
		Total     int    `json:"total"`
		Truncated bool   `json:"truncated"`
		Next      string `json:"next_cursor"`
	}
	list := "/api/v1/lifecycle/issuer-moves/sites?issuer=" + url.QueryEscape(issuer)
	var first, last page
	call("first page of the list", http.MethodGet, list, nil, http.StatusOK, &first)
	if first.Total != sites || len(first.Items) != 100 || !first.Truncated || first.Next != "100" {
		t.Fatalf("first page: total %d, items %d, truncated %v, next %q", first.Total, len(first.Items), first.Truncated, first.Next)
	}
	lastStart := (sites - 1) / 100 * 100
	call("last page of the list", http.MethodGet, list+"&cursor="+strconv.Itoa(lastStart), nil, http.StatusOK, &last)
	if len(last.Items) != sites-lastStart || last.Truncated || last.Next != "" {
		t.Fatalf("last page: %d items, truncated %v, next %q", len(last.Items), last.Truncated, last.Next)
	}
	var owner struct {
		ID string `json:"id"`
	}
	call("", http.MethodPost, "/api/v1/owners", map[string]any{"kind": "workload", "name": "large"}, http.StatusCreated, &owner)
	move := map[string]any{"issuer": issuer, "to_issuer": map[string]any{"source": "platform", "id": "trstctl-issuing-ca"},
		"owner_id": owner.ID, "connector": "nginx", "reason": "leave the old authority"}
	choose := func(p page) []map[string]any {
		var chosen []map[string]any
		for _, site := range p.Items {
			chosen = append(chosen, map[string]any{"key": site.Key, "confirmed": true})
		}
		return chosen
	}
	var review struct {
		Movable, Selected, Total int
		Digest                   string
		Items                    []struct{ Key string }
	}
	move["sites"] = choose(last)
	call("plan of the last page", http.MethodPost, "/api/v1/lifecycle/issuer-moves/preview", move, http.StatusOK, &review)
	if review.Movable != len(last.Items) || review.Selected != len(last.Items) || review.Total != sites || len(review.Items) != 100+len(last.Items) {
		t.Fatalf("plan of the last page: %d movable, %d selected, %d items", review.Movable, review.Selected, len(review.Items))
	}
	move["preview_digest"] = review.Digest
	var started struct {
		Sites []struct {
			Name  string `json:"name"`
			State string `json:"state"`
		} `json:"sites"`
	}
	call("start of the move of one page", http.MethodPost, "/api/v1/lifecycle/issuer-moves", move, http.StatusCreated, &started)
	if len(started.Sites) != len(last.Items) || started.Sites[0].Name != last.Items[0].Name || started.Sites[0].State != "issuing" {
		t.Fatalf("started: %+v", started.Sites)
	}
}
