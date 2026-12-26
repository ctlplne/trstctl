// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/cli"
)

// Creating a source never changes one, and a saved source is changed by an update that runs the
// checks of creating one.
func TestServedDiscoverySourceUpdate(t *testing.T) {
	h := newDiscoveryRelayHarness(t, "source-update")
	tok := seedScopedToken(t, h.store, h.tenant, "discovery:read", "discovery:write")
	reader := seedScopedToken(t, h.store, h.tenant, "discovery:read")
	source := func(name, kind string, targets ...string) map[string]any {
		return map[string]any{"name": name, "kind": kind,
			"config": map[string]any{"targets": targets, "allow_rfc1918": true, "segment": "source-update"}}
	}
	type saved struct {
		ID     string `json:"id"`
		Name   string `json:"name"`
		Config struct {
			Targets []string `json:"targets"`
		} `json:"config"`
	}
	send := func(method, path, token, key string, body any, want int) (saved, string) {
		t.Helper()
		status, raw := secretsReqKey(t, h.servedHarness, method, path, token, key, body)
		if status != want {
			t.Fatalf("%s %s: status %d body %s", method, path, status, raw)
		}
		var out saved
		if status < 300 {
			if err := json.Unmarshal(raw, &out); err != nil {
				t.Fatal(err)
			}
		}
		return out, string(raw)
	}
	const sources = "/api/v1/discovery/sources"
	first, _ := send(http.MethodPost, sources, tok, "create-1", source("edge", "network", "10.42.0.1:443"), http.StatusCreated)
	same, _ := send(http.MethodPost, sources, tok, "create-2", source("edge", "network", "10.42.0.1:443"), http.StatusCreated)
	if same.ID != first.ID {
		t.Fatalf("the same request made another source: %s, %s", first.ID, same.ID)
	}
	_, refusal := send(http.MethodPost, sources, tok, "create-3", source("edge", "network", "10.42.0.2:443"), http.StatusConflict)
	if !strings.Contains(refusal, "update source "+first.ID) {
		t.Fatalf("refusal does not point to the update: %s", refusal)
	}

	path := sources + "/" + first.ID
	send(http.MethodPut, path, reader, "update-0", source("edge", "network", "10.42.0.2:443"), http.StatusForbidden)
	_, refusal = send(http.MethodPut, path, tok, "update-1", source("edge", "ssh", "10.42.0.2:22"), http.StatusConflict)
	if !strings.Contains(refusal, "create a new source") {
		t.Fatalf("a changed kind is refused without the reason: %s", refusal)
	}
	// The checks of creating a source apply: the target must lie in the declared segment.
	send(http.MethodPut, path, tok, "update-2", source("edge", "network", "192.168.9.9:443"), http.StatusBadRequest)
	changed, _ := send(http.MethodPut, path, tok, "update-3", source("edge-renamed", "network", "10.42.0.1:443", "10.42.0.2:443"), http.StatusOK)
	replayed, _ := send(http.MethodPut, path, tok, "update-3", source("edge-renamed", "network", "10.42.0.1:443", "10.42.0.2:443"), http.StatusOK)
	if changed.ID != first.ID || changed.Name != "edge-renamed" || len(changed.Config.Targets) != 2 || replayed.ID != first.ID {
		t.Fatalf("update = %+v, replay = %+v", changed, replayed)
	}

	file := filepath.Join(t.TempDir(), "source.json")
	body, err := json.Marshal(source("edge-renamed", "network", "10.42.0.3:443"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, body, 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if exit := cli.Run(t.Context(), []string{"discovery", "sources", "update", first.ID, "-f", file},
		cli.Env{Server: h.ts.URL, Token: tok, Tenant: h.tenant, HTTPClient: h.ts.Client()}, strings.NewReader(""), &stdout, &stderr); exit != 0 {
		t.Fatalf("cli update: exit %d: %s", exit, stderr.String())
	}
	var list struct {
		Items []saved `json:"items"`
	}
	status, raw := secretsReq(t, h.servedHarness, http.MethodGet, sources, tok, nil)
	if status != http.StatusOK || json.Unmarshal(raw, &list) != nil || len(list.Items) != 1 ||
		len(list.Items[0].Config.Targets) != 1 || list.Items[0].Config.Targets[0] != "10.42.0.3:443" {
		t.Fatalf("sources after the update: %d %s", status, raw)
	}
}
