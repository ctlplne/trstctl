// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/agent"
	"trstctl.com/trstctl/internal/agent/enroll"
	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/store"
)

// shortLivedAgents is the deployment's agent CA, except that its certificates end soon.
type shortLivedAgents struct {
	agentCAIssuer
	life time.Duration
}

func (i shortLivedAgents) SignClientCSRWithTenant(csrDER []byte, tenantID string, roles []string, _ time.Duration, authorityURIs ...string) ([]byte, error) {
	return i.agentCAIssuer.SignClientCSRWithTenant(csrDER, tenantID, roles, i.life, authorityURIs...)
}

func shortLivedAgentAuthority(t *testing.T, h *servedHarness, life time.Duration) *enroll.Authority {
	t.Helper()
	authority, err := enroll.NewAuthorityWithIssuer(shortLivedAgents{agentCAIssuer{caSigner: h.srv.agentCASigner, caCertDER: h.srv.agentCACertDER}, life}, storeTokenStore{st: h.store},
		enroll.WithClientCertificateBinding(agentCertificateBinding(h.store, h.log)), enroll.WithCertificateRecorded(agentCertificateRecorded(h.store, h.log)))
	if err != nil {
		t.Fatal(err)
	}
	return authority
}

// A host that was off until its agent's certificate had ended could never come back by
// itself. With agent_channel.renew_expired_for, the control plane lets such an agent
// renew: only that, only for so long, and only with the last certificate it was given.
func TestAnExpiredAgentMayOnlyRenew(t *testing.T) {
	h := newServedHarness(t, config.Protocols{}, withAgentChannel)
	prepareServedAgentTenant(t, h)
	ctx := t.Context()
	authority := shortLivedAgentAuthority(t, h, 5*time.Second)
	const name = "edge-agent-was-off"
	start := func(dir string) *agent.Agent {
		t.Helper()
		token, err := authority.IssueBootstrapToken(ctx, h.tenant, "")
		if err != nil {
			t.Fatal(err)
		}
		a := agent.New(agent.Config{CommonName: name, BootstrapToken: token, ServerName: "agent.trstctl.local", ServerCAPEM: h.srv.AgentCACertPEM(),
			KeyPath: filepath.Join(dir, "agent.key"), CertPath: filepath.Join(dir, "agent.crt")}, &bootstrapOnlyEnroller{a: authority})
		if err := a.Bootstrap(ctx); err != nil {
			t.Fatal(err)
		}
		return a
	}
	host, stolen := t.TempDir(), t.TempDir()
	a := start(host)
	for _, file := range []string{"agent.key", "agent.crt"} {
		raw, err := os.ReadFile(filepath.Join(host, file)) // #nosec G304 -- test-owned directory (CWE-22)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(stolen, file), raw, 0o600); err != nil { // #nosec G703 -- test-owned directory and fixed names (CWE-22)
			t.Fatal(err)
		}
	}
	thief := agent.New(agent.Config{CommonName: name, ServerName: "agent.trstctl.local", ServerCAPEM: h.srv.AgentCACertPEM(),
		KeyPath: filepath.Join(stolen, "agent.key"), CertPath: filepath.Join(stolen, "agent.crt")}, &bootstrapOnlyEnroller{a: authority})
	if err := thief.Bootstrap(ctx); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Until(a.CertificateNotAfter()) + 200*time.Millisecond)

	service := h.srv.agentSvc.(*bulkheadedAgentService).next.(*agentService)
	// serve runs the listener with one setting, and stop ends it before the next.
	serve := func(window time.Duration) (address string, stop func()) {
		t.Helper()
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		h.srv.agentRenewExpiredFor, service.renewExpiredFor = window, window
		channel, cancel := context.WithCancel(context.Background())
		served := make(chan struct{})
		go func() { defer close(served); h.srv.serveAgentChannel(channel, ln) }()
		return ln.Addr().String(), func() { cancel(); <-served }
	}
	call := func(a *agent.Agent, address string, do func(context.Context, channelClientAdapter) error) error {
		t.Helper()
		credentials, err := a.Credentials()
		if err != nil {
			t.Fatal(err)
		}
		conn, err := transport.Dial(address, credentials)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close() }()
		limited, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		return do(limited, channelClientAdapter{transport.NewAgentClient(conn)})
	}
	beat := func(a *agent.Agent) func(context.Context, channelClientAdapter) error {
		return func(ctx context.Context, client channelClientAdapter) error {
			_, err := a.Heartbeat(ctx, client, nil)
			return err
		}
	}
	renew := func(a *agent.Agent) func(context.Context, channelClientAdapter) error {
		return func(ctx context.Context, client channelClientAdapter) error { return a.RenewOverChannel(ctx, client) }
	}

	for refusal, window := range map[string]time.Duration{"by default": 0, "after the window": time.Nanosecond} {
		address, stop := serve(window)
		if err := call(a, address, renew(a)); status.Code(err) != codes.Unavailable {
			t.Errorf("%s an expired agent got as far as %v, want a refused connection", refusal, err)
		}
		stop()
	}
	address, stop := serve(time.Hour)
	defer stop()
	if err := call(a, address, beat(a)); status.Code(err) != codes.PermissionDenied || !strings.Contains(err.Error(), "expired") {
		t.Errorf("an expired agent did more than renew: %v", err)
	}
	if err := call(a, address, renew(a)); err != nil {
		t.Fatalf("the agent that was off could not renew: %v", err)
	}
	if err := call(a, address, beat(a)); err != nil {
		t.Errorf("the agent did not come back: %v", err)
	}
	if err := call(thief, address, renew(thief)); status.Code(err) != codes.PermissionDenied || !strings.Contains(err.Error(), "latest") {
		t.Errorf("a copy of the old certificate was renewed after the agent itself had renewed: %v", err)
	}
	if block, _ := pem.Decode(a.CertificatePEM()); block == nil || time.Until(a.CertificateNotAfter()) < 23*time.Hour {
		t.Errorf("the renewed certificate ends %s", a.CertificateNotAfter())
	}
}

// Without that setting, a new token for the same name brings the agent back as the same
// agent: what is bound to it stays bound.
func TestAnExpiredAgentEnrollsAgainUnderItsName(t *testing.T) {
	h := newServedHarness(t, config.Protocols{}, withAgentChannel)
	prepareServedAgentTenant(t, h)
	ctx := t.Context()
	old := shortLivedAgentAuthority(t, h, 4*time.Second)
	dir := t.TempDir()
	const name = "edge-agent-came-back"
	start := func(authority *enroll.Authority, token []byte) (*agent.Agent, error) {
		a := agent.New(agent.Config{CommonName: name, BootstrapToken: token, ServerName: "agent.trstctl.local", ServerCAPEM: h.srv.AgentCACertPEM(),
			KeyPath: filepath.Join(dir, "agent.key"), CertPath: filepath.Join(dir, "agent.crt")}, &bootstrapOnlyEnroller{a: authority})
		return a, a.Bootstrap(ctx)
	}
	token := func() []byte {
		t.Helper()
		token, err := h.srv.agentEnroll.IssueBootstrapTokenWithRoles(ctx, h.tenant, name, []string{mtls.AgentRoleHost})
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	first, err := start(old, token())
	if err != nil {
		t.Fatal(err)
	}
	unused := token()
	again, err := start(h.srv.agentEnroll, append([]byte(nil), unused...))
	if err != nil || again.CertificateSerial() != first.CertificateSerial() {
		t.Fatalf("an agent with a valid certificate spent a token on another one (%v)", err)
	}
	time.Sleep(time.Until(first.CertificateNotAfter()) + 200*time.Millisecond)
	back, err := start(h.srv.agentEnroll, unused)
	if err != nil {
		t.Fatalf("the agent could not enroll again under its name: %v", err)
	}
	if back.CertificateSerial() == first.CertificateSerial() || time.Until(back.CertificateNotAfter()) < 23*time.Hour {
		t.Errorf("the agent still has the certificate that ended %s", back.CertificateNotAfter())
	}
	heartbeatEnrolledAgent(t, h, back)
	if _, err := h.store.GetAgent(ctx, h.tenant, agentRowID(h.tenant, name)); err != nil {
		t.Errorf("the agent came back as another one: %v", err)
	}
	restarted, err := start(h.srv.agentEnroll, nil)
	if err != nil || restarted.CertificateSerial() != back.CertificateSerial() {
		t.Errorf("a restart lost the new identity (%v)", err)
	}
}

// The name of an agent is not up for grabs: a token for any name never takes it, and a
// token for exactly this one only once no certificate of the agent works any more.
func TestAnAgentsNameIsEnrolledAgainOnlyByItsOwnToken(t *testing.T) {
	h := newServedHarness(t, config.Protocols{}, withAgentChannel)
	prepareServedAgentTenant(t, h)
	ctx := t.Context()
	const name = "edge-agent-rebuilt"
	enrollOn := func(authority *enroll.Authority, pinned string) (*agent.Agent, error) {
		t.Helper()
		token, err := h.srv.agentEnroll.IssueBootstrapToken(ctx, h.tenant, pinned)
		if err != nil {
			t.Fatal(err)
		}
		a := agent.New(agent.Config{CommonName: name, BootstrapToken: token, ServerName: "agent.trstctl.local", ServerCAPEM: h.srv.AgentCACertPEM()}, &bootstrapOnlyEnroller{a: authority})
		return a, a.Bootstrap(ctx)
	}
	refused := func(what string, err error) {
		t.Helper()
		if !errors.Is(err, store.ErrAgentNameAlreadyEnrolled) {
			t.Errorf("%s: %v, want a refusal", what, err)
		}
	}
	// The review of a token for this name says the same before the token is made.
	writer := seedScopedToken(t, h.store, h.tenant, "agents:write")
	reviewed := func(when, reason string) {
		t.Helper()
		code, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/agents/enrollment-tokens/preview", writer, "", map[string]any{"allowed_identity": name})
		var plan struct {
			Blocked []string `json:"blocked_reasons"`
		}
		if err := json.Unmarshal([]byte(body), &plan); err != nil || code != http.StatusOK {
			t.Fatalf("review %s: HTTP %d, %v: %s", when, code, err, body)
		}
		var named []string
		for _, blocked := range plan.Blocked {
			if strings.HasPrefix(blocked, "This agent ") {
				named = append(named, blocked)
			}
		}
		if reason == "" && len(named) > 0 || reason != "" && (len(named) != 1 || !strings.Contains(named[0], reason)) {
			t.Errorf("review %s gives the reasons %q, want %q", when, named, reason)
		}
		if reason == "" {
			return
		}
		// Making the token anyway only moved the refusal to the host.
		code, body = secretsReqKey(t, h, http.MethodPost, "/api/v1/agents/enrollment-tokens", writer, "make-"+when, map[string]any{"allowed_identity": name})
		if code != http.StatusConflict || !strings.Contains(string(body), reason) {
			t.Errorf("a token made %s = %d %s, want the refusal of its review", when, code, body)
		}
	}
	reviewed("of a new name", "")
	first, err := enrollOn(shortLivedAgentAuthority(t, h, 3*time.Second), name)
	if err != nil {
		t.Fatal(err)
	}
	_, err = enrollOn(h.srv.agentEnroll, name)
	refused("while the agent's certificate is valid", err)
	time.Sleep(time.Until(first.CertificateNotAfter()) + 200*time.Millisecond)
	reviewed("after the certificate ended", "")
	_, err = enrollOn(h.srv.agentEnroll, "")
	refused("with a token for any name", err)
	second, err := enrollOn(h.srv.agentEnroll, name)
	if err != nil {
		t.Fatalf("after the certificate ended: %v", err)
	}
	_, err = enrollOn(h.srv.agentEnroll, name)
	refused("while the second certificate is valid", err)
	reviewed("while the certificate is valid", "still has a valid certificate")
	// The host is gone and with it the serial. One request ends what the agent has.
	revokeAll := func(key string) (int, string, []string) {
		t.Helper()
		code, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/agents/"+agentRowID(h.tenant, name)+"/cert-revocations", writer, key,
			map[string]any{"all": true, "reason": "host rebuilt"})
		var receipt struct {
			Serials []string `json:"serials"`
		}
		_ = json.Unmarshal(body, &receipt)
		return code, string(body), receipt.Serials
	}
	if code, body, serials := revokeAll("lost-host"); code != http.StatusCreated || !slices.Equal(serials, []string{second.CertificateSerial()}) {
		t.Fatalf("revoke what a lost host had = %d %s, want %s", code, body, second.CertificateSerial())
	}
	if code, body, _ := revokeAll("lost-host-again"); code != http.StatusConflict || !strings.Contains(body, "no working certificate") {
		t.Fatalf("revoke it again = %d %s", code, body)
	}
	reviewed("after the certificate was revoked", "")
	third, err := enrollOn(h.srv.agentEnroll, name)
	if err != nil {
		t.Fatalf("after the certificate was revoked: %v", err)
	}
	heartbeatEnrolledAgent(t, h, third)
	if _, err := h.srv.orch.OffboardAgent(ctx, h.tenant, agentRowID(h.tenant, name), "gone"); err != nil {
		t.Fatal(err)
	}
	_, err = enrollOn(h.srv.agentEnroll, name)
	refused("after the agent was offboarded", err)
	reviewed("after the agent was offboarded", "was offboarded")
}
