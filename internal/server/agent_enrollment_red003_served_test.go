// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/agent"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/secretjson"
)

func TestFirstRunNamesTheNewAgentAndWaitsForItsHeartbeat(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, withAgentChannel)
	bearer := seedScopedToken(t, h.store, h.tenant, "agents:read", "agents:write")
	const name = "new-edge"
	const path = "/api/v1/agents/enrollment-tokens"
	input := map[string]any{"allowed_identity": name, "require_unused_identity": true}
	status, _ := secretsReqKey(t, h, http.MethodPost, path, bearer, "empty-name", map[string]any{"require_unused_identity": true})
	if status != http.StatusBadRequest {
		t.Fatalf("new agent mint without a name returned %d", status)
	}
	status, original := secretsReqKey(t, h, http.MethodPost, path, bearer, "guide-mint", input)
	defer secret.Wipe(original)
	if status != http.StatusCreated {
		t.Fatalf("mint for unused name returned %d", status)
	}
	var token struct {
		Token secretjson.StringBytes `json:"token"`
	}
	if err := json.Unmarshal(original, &token); err != nil || len(token.Token) == 0 {
		t.Fatal("mint did not return a bootstrap credential")
	}
	defer secret.Wipe(token.Token)
	a := agent.New(agent.Config{CommonName: name, BootstrapToken: token.Token, ServerName: "agent.trstctl.local",
		ServerCAPEM: h.srv.AgentCACertPEM(), Version: "guide"},
		agent.NewHTTPEnroller(h.ts.URL, h.ts.Client(), agent.WithLoopbackDevHTTP()))
	if err := a.Bootstrap(t.Context()); err != nil {
		t.Fatal(err)
	}
	status, replay := secretsReqKey(t, h, http.MethodPost, path, bearer, "guide-mint", input)
	defer secret.Wipe(replay)
	if status != http.StatusCreated || !bytes.Equal(original, replay) {
		t.Fatalf("same mint after enrollment did not replay its original response (HTTP %d)", status)
	}
	status, _ = secretsReqKey(t, h, http.MethodPost, path, bearer, "new-attempt", input)
	if status != http.StatusConflict {
		t.Fatalf("new mint for an already certified name returned %d", status)
	}
	status, preview := secretsReq(t, h, http.MethodPost, path+"/preview", bearer, input)
	var plan struct {
		Ready          *bool    `json:"ready"`
		BlockedReasons []string `json:"blocked_reasons"`
	}
	if status != http.StatusOK || json.Unmarshal(preview, &plan) != nil || plan.Ready == nil || *plan.Ready || len(plan.BlockedReasons) == 0 {
		t.Fatalf("preview did not explain the occupied name (HTTP %d)", status)
	}
	type heartbeatReceipt struct {
		Name             string
		FirstHeartbeatAt *time.Time `json:"first_heartbeat_at"`
	}
	read := func(query string) []heartbeatReceipt {
		t.Helper()
		status, body := secretsReq(t, h, http.MethodGet, "/api/v1/agents?name="+query, bearer, nil)
		var page struct {
			Agents []heartbeatReceipt
		}
		if status != http.StatusOK || json.Unmarshal(body, &page) != nil {
			t.Fatalf("agent lookup returned %d", status)
		}
		return page.Agents
	}
	for _, row := range read(name) {
		if row.FirstHeartbeatAt != nil {
			t.Fatal("bootstrap alone counted as the first heartbeat")
		}
	}
	heartbeatEnrolledAgent(t, h, a)
	rows := read(name)
	if len(rows) != 1 || rows[0].Name != name || rows[0].FirstHeartbeatAt == nil {
		t.Fatalf("named heartbeat absent from the API: %+v", rows)
	}
	first := *rows[0].FirstHeartbeatAt
	if status, body := secretsReq(t, h, http.MethodGet, "/api/v1/agents?q="+strings.ToUpper(name[1:len(name)-1]), bearer, nil); status != http.StatusOK || !strings.Contains(string(body), `"name":"`+name+`"`) {
		t.Fatalf("search for a part of the name = HTTP %d %s", status, body)
	}
	if status, _ := secretsReq(t, h, http.MethodGet, "/api/v1/agents?name="+name+"&q=x", bearer, nil); status != http.StatusBadRequest {
		t.Fatalf("an exact name together with a search = HTTP %d, want 400", status)
	}
	heartbeatEnrolledAgent(t, h, a)
	rows = read(name)
	if len(rows) != 1 || rows[0].FirstHeartbeatAt == nil || !first.Equal(*rows[0].FirstHeartbeatAt) {
		t.Fatalf("second heartbeat replaced the first receipt: %+v", rows)
	}
	if rows := read("another-edge"); len(rows) != 0 {
		t.Fatalf("lookup of an absent agent returned %d unrelated rows", len(rows))
	}
}

func TestServedEnrollmentTokenPersistsAllowedIdentityRED003(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, withAgentChannel)
	token := seedScopedToken(t, h.store, h.tenant, "agents:write")

	status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/agents/enrollment-tokens", token,
		"red-003-agent-token-pin", map[string]any{"allowed_identity": "node-a"})
	if status != http.StatusCreated {
		t.Fatalf("create enrollment token = %d body %s, want 201", status, body)
	}

	var stored string
	err := h.store.WithTenant(context.Background(), h.tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(context.Background(),
			`SELECT allowed_identity FROM agent_bootstrap_tokens WHERE tenant_id = $1`,
			h.tenant).Scan(&stored)
	})
	if err != nil {
		t.Fatalf("read stored allowed identity: %v", err)
	}
	if stored != "node-a" {
		t.Fatalf("stored allowed_identity = %q, want node-a", stored)
	}
}

func TestServedEnrollmentTokenPublishesExactAgentConnection(t *testing.T) {
	t.Parallel()
	h := newOperatingServedHarness(t, config.Protocols{}, withAgentChannel)
	token := seedScopedToken(t, h.store, h.tenant, "agents:write")

	status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/agents/enrollment-tokens", token,
		"agent-public-connection", map[string]any{"allowed_identity": "relay-a", "roles": []string{"host"}})
	if status != http.StatusCreated {
		t.Fatalf("create enrollment token = %d body %s, want 201", status, body)
	}
	var out struct {
		AgentServer     string `json:"agent_server"`
		AgentServerName string `json:"agent_server_name"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("decode enrollment token response: %v", err)
	}
	if out.AgentServer != "agent.trstctl.local:19443" || out.AgentServerName != "agent.trstctl.local" {
		t.Fatalf("published agent connection = %q / %q, want exact configured address and TLS name", out.AgentServer, out.AgentServerName)
	}
}

func TestServedBootstrapHonorsAllowedIdentityWIRE001(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, withAgentChannel)
	bearer := seedScopedToken(t, h.store, h.tenant, "agents:write")

	mismatchToken := mintServedEnrollmentToken(t, h, bearer, "wire-001-mismatch", "node-a")
	status, body := postServedBootstrap(t, h, mismatchToken, agentCSRWithDNS(t, "node-a", []string{"rogue-node"}))
	if status != http.StatusUnauthorized {
		t.Fatalf("bootstrap with mismatched CSR SAN = %d body %s, want 401", status, body)
	}

	matchToken := mintServedEnrollmentToken(t, h, bearer, "wire-001-match", "node-a")
	status, body = postServedBootstrap(t, h, matchToken, agentCSRWithDNS(t, "node-a", nil))
	if status != http.StatusOK {
		t.Fatalf("bootstrap with matching CSR CN = %d body %s, want 200", status, body)
	}
	var out struct {
		Certificate string `json:"certificate"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("decode bootstrap response: %v", err)
	}
	leaf, err := mtls.FirstCertDER([]byte(out.Certificate))
	if err != nil {
		t.Fatalf("parse issued agent cert: %v", err)
	}
	gotTenant, err := mtls.TenantFromClientCert(leaf)
	if err != nil {
		t.Fatalf("issued agent cert tenant SAN: %v", err)
	}
	if gotTenant != h.tenant {
		t.Fatalf("issued agent cert tenant = %q, want %q", gotTenant, h.tenant)
	}
}

func mintServedEnrollmentToken(t *testing.T, h *servedHarness, bearer, idemKey, allowedIdentity string) string {
	t.Helper()
	status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/agents/enrollment-tokens", bearer,
		idemKey, map[string]any{"allowed_identity": allowedIdentity})
	if status != http.StatusCreated {
		t.Fatalf("create pinned enrollment token = %d body %s, want 201", status, body)
	}
	var out struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("decode enrollment token response: %v", err)
	}
	if out.Token == "" {
		t.Fatal("enrollment token response did not include token")
	}
	return out.Token
}

func postServedBootstrap(t *testing.T, h *servedHarness, token string, csr []byte) (int, []byte) {
	t.Helper()
	body, _ := json.Marshal(map[string]string{
		"token": token,
		"csr":   base64.StdEncoding.EncodeToString(csr),
	})
	req, err := http.NewRequest(http.MethodPost, h.ts.URL+"/enroll/bootstrap", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := h.ts.Client().Do(req)
	if err != nil {
		t.Fatalf("POST /enroll/bootstrap: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, data
}

func agentCSRWithDNS(t *testing.T, cn string, dns []string) []byte {
	t.Helper()
	key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatalf("generate CSR key: %v", err)
	}
	t.Cleanup(key.Destroy)
	csr, err := crypto.CreateCertificateRequest(crypto.CertificateRequestTemplate{
		CommonName: cn,
		DNSNames:   dns,
	}, key)
	if err != nil {
		t.Fatalf("CreateCertificateRequest: %v", err)
	}
	if !mtls.IsCSR(csr) {
		t.Fatal("generated bytes are not a CSR")
	}
	return csr
}
