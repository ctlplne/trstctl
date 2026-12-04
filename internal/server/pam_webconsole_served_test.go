// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"trstctl.com/trstctl/internal/crypto/jose"

	"trstctl.com/trstctl/internal/agent/accessgateway"
	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/attest"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/infratest"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/objectstore/s3test"
	"trstctl.com/trstctl/internal/store"
)

const a273ConsolePassword = "Lab-Console-Pass-7!"

// a273Capture is the browser's side of the network: every connection the
// browser opens to the CLI's tunnel passes through it, and it keeps every
// byte both ways.
type a273Capture struct {
	ln    net.Listener
	mu    sync.Mutex
	bytes bytes.Buffer
}

func startA273Capture(t *testing.T, tunnel string) *a273Capture {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	c := &a273Capture{ln: ln}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			browser, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = browser.Close() }()
				// The tunnel prints a per-session localhost name (C0237); the
				// listener behind it is on the loopback address.
				_, port, _ := net.SplitHostPort(tunnel)
				upstream, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", port))
				if err != nil {
					return
				}
				defer func() { _ = upstream.Close() }()
				done := make(chan struct{}, 2)
				pipe := func(dst, src net.Conn) {
					buf := make([]byte, 32<<10)
					for {
						n, err := src.Read(buf)
						if n > 0 {
							c.mu.Lock()
							c.bytes.Write(buf[:n])
							c.mu.Unlock()
							if _, werr := dst.Write(buf[:n]); werr != nil {
								break
							}
						}
						if err != nil {
							break
						}
					}
					if tcp, ok := dst.(*net.TCPConn); ok {
						_ = tcp.CloseWrite()
					}
					done <- struct{}{}
				}
				go pipe(upstream, browser)
				go pipe(browser, upstream)
				<-done
				<-done
			}()
		}
	}()
	return c
}

// a273Browser is a browser on the session's own localhost name: its URLs and
// Host header carry that name, while its connections go to the loopback
// listener (the capture's, when given) so no name lookup is involved.
func a273Browser(t *testing.T, tunnel string, via *a273Capture) (*http.Client, string) {
	t.Helper()
	host, port, err := net.SplitHostPort(tunnel)
	if err != nil {
		t.Fatal(err)
	}
	dial := net.JoinHostPort("127.0.0.1", port)
	if via != nil {
		dial = via.ln.Addr().String()
		_, port, _ = net.SplitHostPort(dial)
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	transport := &http.Transport{DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, dial)
	}}
	t.Cleanup(transport.CloseIdleConnections)
	return &http.Client{Jar: jar, Timeout: 30 * time.Second, Transport: transport}, "http://" + net.JoinHostPort(host, port)
}

func (c *a273Capture) seen() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]byte(nil), c.bytes.Bytes()...)
}

var (
	a273OpenLine = regexp.MustCompile(`Open http://(t-[0-9a-f]{24}\.localhost:\d+)/\?trstctl_tunnel=([0-9a-f]{64}) in your browser`)
	a273CSRF     = regexp.MustCompile(`name="csrf" value="([0-9a-f]+)"`)
	a273Absolute = regexp.MustCompile(`<a href="([^"]+)" id="absolute">`)
)

func bootstrapA273Browser(t *testing.T, browser *http.Client, base, cliOutput string) string {
	t.Helper()
	match := a273OpenLine.FindStringSubmatch(cliOutput)
	if match == nil {
		t.Fatal("CLI did not print a signed loopback browser URL")
	}
	entry := base + "/?trstctl_tunnel=" + match[2]
	if browser.Jar == nil {
		t.Fatal("browser needs a cookie jar for the signed loopback bootstrap")
	}
	local, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	a201Await(t, "the signed browser entry", func() bool {
		resp, err := browser.Get(entry)
		if err != nil {
			return false
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		for _, cookie := range browser.Jar.Cookies(local) {
			if cookie.Name == "trstctl_tunnel" && cookie.Value == match[2] {
				return true
			}
		}
		return false
	})
	return entry
}

// TestServedWebConsoleSessionA273: an internal web admin console is reached
// only through its gateway. A webconsole target vaults the account and names
// the console's route; an access template sets how the gateway signs in (the
// console's own form); a reviewed session through the template is opened
// with the CLI tunnel, and a browser on it completes a settings task. The
// console's password and its session cookies appear nowhere in the browser's
// cookie jar, its network traffic, the CLI's output or the gateway's log;
// the sealed recording has the task with the credential and a password field
// masked; links the console writes with its own origin keep the browser on
// the tunnel (A273-O2); terminating the session stops the browser's access.
// A session without a template that signs in, a misdeclared target or
// template, and a check-out of the account are refused. A console under a
// path is reached only under it (A273-O3). A console whose provider rotates its
// account has it rotated after each session (A273-O4), and a console that
// signs in through an identity provider is signed in through it (A273-O1).
func TestServedWebConsoleSessionA273(t *testing.T) {
	if testing.Short() {
		t.Skip("gateway session proof")
	}
	console := infratest.StartWebConsole("admin", a273ConsolePassword)
	t.Cleanup(console.Close)
	// A273-O4: a server management controller whose console account its
	// Redfish provider rotates in place.
	bmc := infratest.StartRedfish("Administrator", "a273-bmc-admin-password")
	t.Cleanup(bmc.Close)
	bmc.AddAccount("ops", "a273-bmc-ops-password-1", "Operator")
	bmcProviders, err := dynamicSecretProvidersFromConfig(context.Background(), []config.DynamicSecretProviderConfig{{TenantID: servedTestTenant,
		ID: "a273-bmc", Type: "redfish", Endpoint: bmc.URL(), TLSCARef: writeServedCredentialFile(t, "a273-bmc-ca", string(bmc.CAPEM())),
		AdminUser: "Administrator", PasswordRef: writeServedCredentialFile(t, "a273-bmc-admin", "a273-bmc-admin-password"),
		AllowedRoles: []string{"bmc/a273-ops"}, RoleBindings: map[string]string{"bmc/a273-ops": "ops"}, MaxTTL: "1h", AllowStaticRotation: true,
		AllowPrivate: true, PrivateEgressCIDRs: []string{"127.0.0.1/32"}}}, nil, serverTestPrincipalKEK(), nil)
	if err != nil {
		t.Fatal(err)
	}
	// TRSTCTL_A273_BROWSER_DIR (opt-in) holds the session open for a real
	// browser: the test writes the tunnel's address to <dir>/url, waits for
	// <dir>/done, checks the browser's traffic too, and after terminating
	// writes <dir>/terminated and waits for <dir>/exit.
	browserDir := os.Getenv("TRSTCTL_A273_BROWSER_DIR")
	ttl, maxTTL := 120, 3*time.Minute
	if browserDir != "" {
		ttl, maxTTL = 1500, 30*time.Minute
	}

	f := &gatewayFixture{t: t, objects: s3test.NewServer(t), gatewayLog: &lockedBuffer{}, dir: t.TempDir()}
	if f.auditKey, err = jose.GenerateRSASigningKey("audit-export"); err != nil {
		t.Fatal(err)
	}
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f.gatewayAddr = raw.Addr().String()
	gatewayID := agentRowID(servedTestTenant, "role-agent")
	f.h = newRoleHarnessWithEventOptions(t, []string{mtls.AgentRoleGateway}, []string{relay.KindAccessGatewayWebSession}, nil, withSecretsEnabled(t, nil), func(d *Deps) {
		d.PAM = PAMConfig{Enabled: true, DefaultTTL: time.Minute, MaxTTL: maxTTL, ExpiryInterval: 50 * time.Millisecond,
			WebConsoleAllowLoopback: true, Attestors: []attest.Attestor{servedPAMAttestor{}}}
		d.ArchiveObjectStore = f.objects.Open(t)
		d.AuditSigningKey = f.auditKey
		d.TenantDynamicSecretProviders = DynamicSecretProviderRegistry{servedTestTenant: bmcProviders.ForTenant(servedTestTenant)}
	})
	h := f.h
	if _, err := h.client.Heartbeat(context.Background(), &transport.HeartbeatRequest{AgentID: h.agent, Version: "a273", Status: "active",
		Executors: &transport.ExecutorReport{Version: "a273", Kinds: []transport.ExecutorKind{{Kind: relay.KindAccessGatewayWebSession}}}}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	f.ctx = ctx
	startServedExternalCADispatcher(t, h.servedHarness)
	go h.srv.RunPAMSessionExpiry(ctx)
	f.requester = seedScopedTokenSubject(t, h.store, h.tenant, "a273-requester", "access:read", "access:write")
	f.reviewerOne = seedScopedTokenSubject(t, h.store, h.tenant, "a273-reviewer-one", "access:approve")
	f.reviewerTwo = seedScopedTokenSubject(t, h.store, h.tenant, "a273-reviewer-two", "access:approve")
	f.operator = seedScopedTokenSubject(t, h.store, h.tenant, "a273-operator", "access:read", "access:write", "access:targets.write", "access:terminate", "secrets:read")
	custodian := seedScopedTokenSubject(t, h.store, h.tenant, "a273-custodian", "secrets:read", "secrets:write")

	const account = "consoles/a273-lab-admin"
	value, _ := json.Marshal(map[string]string{"username": "admin", "password": a273ConsolePassword})
	if status, body := secretsReqKey(t, h.servedHarness, http.MethodPost, "/api/v1/secrets/store", custodian, "a273-seed",
		map[string]any{"name": account, "value": string(value)}); status != http.StatusCreated && status != http.StatusOK {
		t.Fatalf("vault the console account: %d %s", status, body)
	}
	route := map[string]any{"url": console.URL(), "ca_pem": string(console.CAPEM())}
	untrustedRegistrar := seedScopedTokenSubject(t, h.store, h.tenant, "cr072-untrusted-registrar", "access:targets.write")
	if status, body := secretsReqKey(t, h.servedHarness, http.MethodPost, "/api/v1/access/targets", untrustedRegistrar,
		"cr072-untrusted-target", map[string]any{"id": "cr072-untrusted", "target_type": "webconsole",
			"account_secret": account, "allowed_roles": []string{account}, "gateway_agent_id": gatewayID,
			"gateway_address": f.gatewayAddr, "web": route}); status != http.StatusForbidden {
		t.Fatalf("CR-072: target writer without secrets:read registered an account bound to its chosen origin: HTTP %d %s", status, body)
	}
	if _, err := h.store.GetPAMTarget(context.Background(), h.tenant, "webconsole", "cr072-untrusted"); !errors.Is(err, store.ErrPAMTargetNotFound) {
		t.Fatalf("CR-072: refused registration left a target record: %v", err)
	}
	register := func(key string, target map[string]any) (int, []byte) {
		t.Helper()
		body := map[string]any{"target_type": "webconsole", "account_secret": account, "allowed_roles": []string{account},
			"gateway_agent_id": gatewayID, "gateway_address": f.gatewayAddr, "web": route}
		for k, v := range target {
			body[k] = v
		}
		return secretsReqKey(t, h.servedHarness, http.MethodPost, "/api/v1/access/targets", f.operator, key, body)
	}
	for name, target := range map[string]map[string]any{
		"plain http":     {"id": "a273-plain", "web": map[string]any{"url": "http://console.internal.example"}},
		"route climbs":   {"id": "a273-path", "web": map[string]any{"url": "https://console.internal.example/admin/../other"}},
		"no route":       {"id": "a273-noroute", "web": nil},
		"with provider":  {"id": "a273-provider", "provider_id": "some-provider"},
		"no gateway":     {"id": "a273-nogw", "gateway_agent_id": "", "gateway_address": ""},
		"other password": {"id": "a273-roles", "allowed_roles": []string{"someone-else"}},
	} {
		if status, body := register("a273-bad-"+name, target); status == http.StatusCreated {
			t.Fatalf("%s: a misdeclared web console target was registered: %s", name, body)
		}
	}
	if status, body := register("a273-register", map[string]any{"id": "a273-lab-console"}); status != http.StatusCreated ||
		!strings.Contains(string(body), `"target_type":"webconsole"`) || !strings.Contains(string(body), console.URL()) {
		t.Fatalf("register the console = %d %s", status, body)
	}

	template := func(key string, signIn map[string]any) (int, api.PAMAccessTemplate) {
		t.Helper()
		status, body := secretsReqKey(t, h.servedHarness, http.MethodPost, "/api/v1/access/templates", f.operator, key, map[string]any{
			"name": "a273-" + key, "reason": "Reviewed console maintenance", "required_approvals": 2, "max_ttl_seconds": ttl, "web_sign_in": signIn})
		var saved api.PAMAccessTemplate
		_ = json.Unmarshal(body, &saved)
		return status, saved
	}
	if status, _ := template("bad-mode", map[string]any{"mode": "saml"}); status != http.StatusUnprocessableEntity {
		t.Fatalf("a template with an unknown sign-in mode = %d", status)
	}
	if status, _ := template("bad-header", map[string]any{"mode": "header", "header": "Cookie"}); status != http.StatusUnprocessableEntity {
		t.Fatalf("a template putting the token in the Cookie header = %d", status)
	}
	status, signsIn := template("form", map[string]any{"mode": "form", "login_path": "/login", "username_field": "username",
		"password_field": "password", "browser_cookies": []string{infratest.WebConsoleXSRFCookie}})
	if status != http.StatusCreated || signsIn.WebSignIn == nil || signsIn.WebSignIn.Mode != "form" {
		t.Fatalf("save the console's template = %d %+v", status, signsIn)
	}
	request := func(templateID string) map[string]any {
		r := map[string]any{"target_type": "webconsole", "target_id": "a273-lab-console", "role": account, "ttl_seconds": ttl,
			"reason": "rotate the banner", "method": "stub_pam", "payload_base64": "Z2VudWluZQ=="}
		if templateID != "" {
			r["template_id"] = templateID
		}
		return r
	}
	untemplated := request("")
	untemplated["request_id"] = uuid.NewString()
	if status, body := secretsReqKey(t, h.servedHarness, http.MethodPost, "/api/v1/access/session-requests", f.requester, "a273-untemplated", untemplated); status != http.StatusUnprocessableEntity ||
		!strings.Contains(string(body), "web_sign_in") {
		t.Fatalf("a session without a template that signs in = %d %s", status, body)
	}
	if status, body := secretsReqKey(t, h.servedHarness, http.MethodPost, "/api/v1/access/checkouts", f.requester, "a273-checkout",
		map[string]any{"request_id": uuid.NewString(), "target_type": "webconsole", "target_id": "a273-lab-console", "reason": "show me the password", "ttl_seconds": 120}); status < 400 ||
		strings.Contains(string(body), a273ConsolePassword) {
		t.Fatalf("a check-out of the console account = %d %s", status, body)
	}

	// The gateway's server certificate names the address its targets bind.
	cert, err := mtls.NewRenewingServerCertificate(h.srv.AgentCACertPEM(), []string{"127.0.0.1"}, func(csr []byte) ([]byte, error) {
		resp, err := h.client.SignGatewayServerCertificate(context.Background(), &transport.SignGatewayServerCertificateRequest{CSRDER: csr, Hosts: []string{"127.0.0.1"}})
		if err != nil {
			return nil, err
		}
		block, _ := pem.Decode(resp.CertificatePEM)
		if block == nil {
			return nil, fmt.Errorf("not PEM")
		}
		return block.Bytes, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cert.Close)
	ln, err := mtls.GatewayWrapListener(raw, cert)
	if err != nil {
		t.Fatal(err)
	}
	f.gw, err = accessgateway.New(accessgateway.Config{Channel: &sshCollectionServedChannel{t: t, h: h}, Listener: ln,
		ClaimInterval: 100 * time.Millisecond, ExtendInterval: 200 * time.Millisecond,
		Logf: func(format string, args ...any) {
			_, _ = f.gatewayLog.Write([]byte(strings.TrimSpace(fmt.Sprintf(format, args...)) + "\n"))
		}})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = f.gw.Run(ctx) }()
	f.api = httptest.NewServer(h.srv.Handler())
	t.Cleanup(f.api.Close)

	session := servedPAMReviewedOpen(t, h.servedHarness, f.requester, f.reviewerOne, f.reviewerTwo, "a273-open", request(signsIn.ID))
	if session.Delivery != "gateway" || session.Gateway == nil {
		t.Fatalf("the console session was not delivered through its gateway: %+v", session)
	}
	// The reviewers saw both where the credential goes and how the gateway signs in.
	if status, body := secretsReq(t, h.servedHarness, http.MethodGet, "/api/v1/approval-requests?status=consumed", f.reviewerOne, nil); status != http.StatusOK ||
		!strings.Contains(string(body), "pam-web-sign-in:form") ||
		!strings.Contains(string(body), "pam-web-origin:"+console.URL()) ||
		!strings.Contains(string(body), "pam-web-account-secret:"+account) {
		t.Fatalf("CR-072: the reviewed request lacks the sign-in, console origin or account reference: %d %s", status, body)
	}
	out, stop := f.connect(session.ID, session.Gateway.Ticket, a273OpenLine.MatchString)
	defer stop()
	capture := startA273Capture(t, a273OpenLine.FindStringSubmatch(out)[1])
	browser, base := a273Browser(t, a273OpenLine.FindStringSubmatch(out)[1], capture)
	entry := bootstrapA273Browser(t, browser, base, out)
	get := func(path string) (int, string, error) {
		resp, err := browser.Get(base + path)
		if err != nil {
			return 0, "", err
		}
		defer func() { _ = resp.Body.Close() }()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body), nil
	}
	var page string
	a201Await(t, "the console through the gateway", func() bool {
		status, body, err := get("/")
		page = body
		return err == nil && status == http.StatusOK && strings.Contains(body, "Signed in as admin")
	})
	status, page, err = get("/settings")
	m := a273CSRF.FindStringSubmatch(page)
	if err != nil || status != http.StatusOK || m == nil {
		t.Fatalf("the settings page: %d %v %s (gateway: %s)", status, err, page, f.gatewayLog.String())
	}
	form := url.Values{"csrf": {m[1]}, "banner": {"maintenance tonight"}, "new_password": {"Fresh-Service-Pass-9"}}
	req, _ := http.NewRequest(http.MethodPost, base+"/settings", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", base)
	resp, err := browser.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || console.Banner() != "maintenance tonight" || console.NewPasswordsSubmitted() != 1 {
		t.Fatalf("the operator's task: %d, banner %q", resp.StatusCode, console.Banner())
	}
	if _, page, err := get("/account"); err != nil || strings.Contains(page, a273ConsolePassword) || !strings.Contains(page, strings.Repeat("*", len(a273ConsolePassword))) {
		t.Fatalf("the account page reached the browser with the password (%v): %s", err, page)
	}
	// A273-O2: pages, headers and API answers that name the console's own
	// origin name the browser's tunnel instead, and a link followed as
	// written stays on the tunnel.
	if resp, err = browser.Get(base + "/links"); err != nil {
		t.Fatal(err)
	}
	links, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	absolute := a273Absolute.FindSubmatch(links)
	if absolute == nil || string(absolute[1]) != base+"/settings" || resp.Header.Get("Refresh") != "600; url=/settings" {
		t.Fatalf("the links page left the tunnel: Refresh %q\n%s", resp.Header.Get("Refresh"), links)
	}
	if policy := resp.Header.Get("Content-Security-Policy"); !strings.Contains(policy, "connect-src 'self' ws://"+strings.TrimPrefix(base, "http://")) || strings.Contains(policy, "upgrade-insecure-requests") {
		t.Fatalf("the console's policy does not fit the tunnel: %q", policy)
	}
	if followed, err := browser.Get(string(absolute[1])); err != nil {
		t.Fatal(err)
	} else {
		settings, _ := io.ReadAll(followed.Body)
		_ = followed.Body.Close()
		if followed.StatusCode != http.StatusOK || !a273CSRF.Match(settings) {
			t.Fatalf("the absolute link followed: %d %s", followed.StatusCode, settings)
		}
	}
	if status, body, err := get("/api/links"); err != nil || status != http.StatusOK || body != `{"self":"`+strings.ReplaceAll(base+"/api/whoami", "/", `\/`)+`"}` {
		t.Fatalf("the JSON answer naming the console: %d %v %s", status, err, body)
	}

	local, _ := url.Parse(base)
	for _, c := range browser.Jar.Cookies(local) {
		if c.Name != infratest.WebConsoleXSRFCookie && c.Name != "trstctl_tunnel" {
			t.Fatalf("the browser holds the console's cookie %s", c.Name)
		}
	}
	leaks := append([]string{a273ConsolePassword, infratest.WebConsoleSessionCookie, infratest.WebConsolePreCookie}, console.SessionCookies()...)
	for _, leak := range leaks {
		for where, text := range map[string]string{"network traffic": string(capture.seen()), "CLI output": out, "gateway log": f.gatewayLog.String()} {
			if strings.Contains(text, leak) {
				t.Fatalf("the browser's %s carries %q", where, leak)
			}
		}
	}
	if console.Failed("admin") != 0 || console.SignIns() != 1 {
		t.Fatalf("the console saw %d failed and %d good sign-ins", console.Failed("admin"), console.SignIns())
	}
	// The console's origin reaches the browser only inside a look-alike.
	if seen := capture.seen(); bytes.Contains(seen, []byte(strings.ReplaceAll(console.URL(), "/", `\/`))) ||
		bytes.Count(seen, []byte(console.URL())) != bytes.Count(seen, []byte(console.URL()+".example")) {
		t.Fatal("the console's own origin reached the browser's network traffic")
	}
	if browserDir != "" {
		a273AwaitBrowser(t, browserDir, "url", entry, "done")
		for _, leak := range append(leaks, console.SessionCookies()...) {
			if bytes.Contains(capture.seen(), []byte(leak)) {
				t.Fatalf("the real browser's traffic carries %q", leak)
			}
		}
	}

	// Terminating the session stops the browser's access.
	if status, body := secretsReqKey(t, h.servedHarness, http.MethodPost, "/api/v1/access/sessions/"+session.ID+"/terminate", f.operator, "a273-terminate",
		map[string]any{"reason": "A273 proof complete"}); status != http.StatusAccepted {
		t.Fatalf("terminate = %d %s", status, body)
	}
	browser.CloseIdleConnections()
	a201Await(t, "the terminated session stops serving the browser", func() bool {
		browser.CloseIdleConnections()
		status, body, err := get("/settings")
		return err != nil || (status != http.StatusOK && !strings.Contains(body, "Settings"))
	})
	a201Await(t, "the console session's recording seals", func() bool {
		status, body := secretsReq(t, h.servedHarness, http.MethodGet, "/api/v1/access/sessions/"+session.ID+"/recording", f.requester, nil)
		return status == http.StatusOK && strings.Contains(string(body), `"status":"sealed"`)
	})
	text := recordingText(t, h, session.ID)
	for _, want := range []string{"sign-in: form POST /session: signed in", "request: GET /settings", "request: POST /settings body=banner=maintenance+tonight&",
		"new_password=[masked:field]", "response: 200 text/html", `value="` + strings.Repeat("*", len(a273ConsolePassword)) + `"`} {
		if !strings.Contains(text, want) {
			t.Fatalf("the recording lacks %q:\n%s", want, text)
		}
	}
	for _, leak := range append([]string{a273ConsolePassword, "Fresh-Service-Pass-9"}, console.SessionCookies()...) {
		if strings.Contains(text, leak) {
			t.Fatalf("the recording keeps %q", leak)
		}
	}
	if served := strings.Join(console.Served(), "\n"); !strings.Contains(served, "POST /settings") || strings.Contains(served, "POST /login") {
		t.Fatalf("the console served:\n%s", served)
	}
	if browserDir != "" {
		a273AwaitBrowser(t, browserDir, "terminated", "terminated\n", "exit")
	}

	// A273-O3: a console that lives under a path. Its target names the path,
	// a template whose sign-in page lies outside it is refused when the
	// session is requested, and through the session's tunnel the browser
	// lands on the path and reaches only it, never another application on the
	// same host.
	underPath := infratest.StartWebConsoleUnder("admin", a273ConsolePassword, "/console")
	t.Cleanup(underPath.Close)
	if status, body := register("a273-register-path", map[string]any{"id": "a273-path-console", "web": map[string]any{"url": underPath.Route(), "ca_pem": string(underPath.CAPEM())}}); status != http.StatusCreated ||
		!strings.Contains(string(body), underPath.Route()) {
		t.Fatalf("register the console under a path = %d %s", status, body)
	}
	pathRequest := func(templateID string) map[string]any {
		r := request(templateID)
		r["target_id"] = "a273-path-console"
		return r
	}
	outside := pathRequest(signsIn.ID)
	outside["request_id"] = uuid.NewString()
	if status, body := secretsReqKey(t, h.servedHarness, http.MethodPost, "/api/v1/access/session-requests", f.requester, "a273-path-outside", outside); status != http.StatusUnprocessableEntity ||
		!strings.Contains(string(body), "outside the console's path /console/") {
		t.Fatalf("a template signing in outside the console's path = %d %s", status, body)
	}
	status, pathSignsIn := template("form-path", map[string]any{"mode": "form", "login_path": "/console/login", "username_field": "username", "password_field": "password"})
	if status != http.StatusCreated {
		t.Fatalf("save the path console's template = %d", status)
	}
	pathSession := servedPAMReviewedOpen(t, h.servedHarness, f.requester, f.reviewerOne, f.reviewerTwo, "a273-open-path", pathRequest(pathSignsIn.ID))
	pathOut, stopPath := f.connect(pathSession.ID, pathSession.Gateway.Ticket, a273OpenLine.MatchString)
	defer stopPath()
	pathCapture := startA273Capture(t, a273OpenLine.FindStringSubmatch(pathOut)[1])
	pathBrowser, pathBase := a273Browser(t, a273OpenLine.FindStringSubmatch(pathOut)[1], pathCapture)
	bootstrapA273Browser(t, pathBrowser, pathBase, pathOut)
	a201Await(t, "the console under a path through the gateway", func() bool {
		resp, err := pathBrowser.Get(pathBase + "/")
		if err != nil {
			return false
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode == http.StatusOK && resp.Request.URL.Path == "/console/" && strings.Contains(string(body), "Signed in as admin")
	})
	for _, elsewhere := range []string{"/other-app", "/console/../other-app"} {
		resp, err := pathBrowser.Get(pathBase + elsewhere)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden || strings.Contains(string(body), "another application") {
			t.Fatalf("%s outside the console's path: %d %s", elsewhere, resp.StatusCode, body)
		}
	}
	if served := strings.Join(underPath.Served(), "\n"); strings.Contains(served, "other-app") || !strings.Contains(served, "POST /console/session") {
		t.Fatalf("the host under a path served:\n%s", served)
	}
	if status, body := secretsReqKey(t, h.servedHarness, http.MethodPost, "/api/v1/access/sessions/"+pathSession.ID+"/terminate", f.operator, "a273-terminate-path",
		map[string]any{"reason": "A273-O3 proof complete"}); status != http.StatusAccepted {
		t.Fatalf("terminate the path session = %d %s", status, body)
	}
	servedWebConsoleAccountRotatesAfterSession(t, f, bmc, gatewayID, custodian, account, request, template)
	servedWebConsoleSingleSignOn(t, f, gatewayID, account, request, template)
}

// a273AwaitBrowser writes note to <dir>/<write> and waits (up to half an
// hour) for <dir>/<await>.
func a273AwaitBrowser(t *testing.T, dir, write, note, await string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, write), []byte(note), 0o600); err != nil { // #nosec G703 -- the operator-named handshake directory of an opt-in test run, with constant file names (CWE-22)
		t.Fatal(err)
	}
	for deadline := time.Now().Add(30 * time.Minute); ; time.Sleep(time.Second) {
		if _, err := os.Stat(filepath.Join(dir, await)); err == nil { // #nosec G703 -- the operator-named handshake directory of an opt-in test run, with constant file names (CWE-22)
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("no browser wrote %s", await)
		}
	}
}

// servedWebConsoleAccountRotatesAfterSession is A273-O4: a web console target
// names the in-place provider that rotates its account. A server management
// controller's console signs in by basic authentication as its vaulted
// operator account; once the session ends, the account rotates once through
// the controller's Redfish provider, so the password the session used no
// longer signs in and the vault holds the one that does. A provider that does
// not rotate the account is refused, and a session to a console without a
// provider rotates nothing.
func servedWebConsoleAccountRotatesAfterSession(t *testing.T, f *gatewayFixture, bmc *infratest.Redfish, gatewayID, custodian, unrotated string,
	request func(string) map[string]any, template func(string, map[string]any) (int, api.PAMAccessTemplate)) {
	t.Helper()
	h, ctx := f.h, f.ctx
	const bmcAccount, initial = "bmc/a273-ops", "a273-bmc-ops-password-1"
	value, _ := json.Marshal(map[string]string{"username": "ops", "password": initial})
	if status, body := secretsReqKey(t, h.servedHarness, http.MethodPost, "/api/v1/secrets/store", custodian, "a273-bmc-seed",
		map[string]any{"name": bmcAccount, "value": string(value)}); status != http.StatusCreated && status != http.StatusOK {
		t.Fatalf("vault the controller's account: %d %s", status, body)
	}
	target := func(id, accountSecret string) map[string]any {
		return map[string]any{"id": id, "target_type": "webconsole", "account_secret": accountSecret, "allowed_roles": []string{accountSecret},
			"provider_id": "a273-bmc", "gateway_agent_id": gatewayID, "gateway_address": f.gatewayAddr,
			"web": map[string]any{"url": bmc.URL(), "ca_pem": string(bmc.CAPEM())}}
	}
	if status, body := secretsReqKey(t, h.servedHarness, http.MethodPost, "/api/v1/access/targets", f.operator, "a273-bmc-wrong",
		target("a273-bmc-wrong", unrotated)); status == http.StatusCreated {
		t.Fatalf("a console whose provider does not rotate its account was registered: %s", body)
	}
	if status, body := secretsReqKey(t, h.servedHarness, http.MethodPost, "/api/v1/access/targets", f.operator, "a273-bmc-register",
		target("a273-bmc-console", bmcAccount)); status != http.StatusCreated || !strings.Contains(string(body), `"provider_id":"a273-bmc"`) {
		t.Fatalf("register the controller's console = %d %s", status, body)
	}
	status, basic := template("basic", map[string]any{"mode": "basic"})
	if status != http.StatusCreated {
		t.Fatalf("save the basic sign-in template = %d", status)
	}
	req := request(basic.ID)
	req["target_id"], req["role"] = "a273-bmc-console", bmcAccount
	session := servedPAMReviewedOpen(t, h.servedHarness, f.requester, f.reviewerOne, f.reviewerTwo, "a273-open-bmc", req)
	out, stop := f.connect(session.ID, session.Gateway.Ticket, a273OpenLine.MatchString)
	defer stop()
	browser, base := a273Browser(t, a273OpenLine.FindStringSubmatch(out)[1], nil)
	bootstrapA273Browser(t, browser, base, out)
	a201Await(t, "the controller's console through the gateway", func() bool {
		resp, err := browser.Get(base + "/redfish/v1/AccountService/Accounts")
		if err != nil {
			return false
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode == http.StatusOK && strings.Contains(string(body), "Members")
	})
	if !bmc.SignsIn("ops", initial) {
		t.Fatal("the vaulted account did not sign in before the session ended")
	}
	if status, body := secretsReqKey(t, h.servedHarness, http.MethodPost, "/api/v1/access/sessions/"+session.ID+"/terminate", f.operator, "a273-terminate-bmc",
		map[string]any{"reason": "A273-O4 proof complete"}); status != http.StatusAccepted {
		t.Fatalf("terminate the controller session = %d %s", status, body)
	}
	// The expiry worker queues the rotation once the session has ended, and
	// records it on the session.
	var commandID string
	a201Await(t, "the ended session queues its account's rotation", func() bool {
		err := h.store.SystemPool().QueryRow(ctx, `SELECT account_rotation_command_id FROM pam_sessions WHERE tenant_id=$1 AND id=$2 AND account_rotation_provider='a273-bmc'`,
			h.tenant, session.ID).Scan(&commandID)
		return err == nil && commandID != ""
	})
	var view staticRotationCommandView
	for deadline := time.Now().Add(90 * time.Second); ; {
		staticRotationDueFor(t, h.servedHarness, h.tenant)
		h.srv.dispatchOnce(ctx)
		status, raw := secretsReq(t, h.servedHarness, http.MethodGet, "/api/v1/secrets/rotations/"+commandID, custodian, nil)
		if status != http.StatusOK || json.Unmarshal(raw, &view) != nil {
			t.Fatalf("read the session's account rotation: %d %s", status, raw)
		}
		if view.Terminal {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the session's account rotation did not finish: %s", raw)
		}
		time.Sleep(50 * time.Millisecond)
	}
	status, raw := secretsReq(t, h.servedHarness, http.MethodGet, "/api/v1/secrets/store/"+bmcAccount, custodian, nil)
	var vault struct {
		Value string `json:"value"`
	}
	var current struct {
		Password string `json:"password"`
	}
	if view.Phase != "completed" || status != http.StatusOK || json.Unmarshal(raw, &vault) != nil || json.Unmarshal([]byte(vault.Value), &current) != nil ||
		current.Password == initial || !bmc.SignsIn("ops", current.Password) || bmc.SignsIn("ops", initial) {
		t.Fatalf("the session's password was not retired for the vault's new one (rotation %s)", view.Phase)
	}
	// One rotation per session; the console without a provider rotates nothing.
	var rotations, unrotatedSessions int
	if err := h.store.SystemPool().QueryRow(ctx, `SELECT count(*) FROM secret_static_rotation_commands WHERE tenant_id=$1 AND secret_key=$2`, h.tenant, bmcAccount).Scan(&rotations); err != nil || rotations != 1 {
		t.Fatalf("the session's account rotated %d times: %v", rotations, err)
	}
	if err := h.store.SystemPool().QueryRow(ctx, `SELECT count(*) FROM pam_sessions WHERE tenant_id=$1 AND target_type='webconsole' AND target_id='a273-lab-console' AND account_rotation_provider=''`,
		h.tenant).Scan(&unrotatedSessions); err != nil || unrotatedSessions != 1 {
		t.Fatalf("the console without a provider: %d sessions without a rotation: %v", unrotatedSessions, err)
	}
}

// servedWebConsoleSingleSignOn is A273-O1: a console that signs its users in
// only through an OpenID Connect provider. Its target names the provider on
// its route; a template signing in by the console's own form is refused for
// it; a single sign-on session through the CLI tunnel shows the console
// signed in, and the browser's network traffic carries neither the password,
// nor the provider's origin, nor either side's cookies.
func servedWebConsoleSingleSignOn(t *testing.T, f *gatewayFixture, gatewayID, account string,
	request func(string) map[string]any, template func(string, map[string]any) (int, api.PAMAccessTemplate)) {
	t.Helper()
	h := f.h
	idp, err := infratest.StartOIDCProvider("admin", a273ConsolePassword)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(idp.Close)
	console := infratest.StartSSOWebConsole(idp, "a273-sso-console", "a273-sso-client-secret")
	t.Cleanup(console.Close)
	route := map[string]any{"url": console.URL(), "ca_pem": string(console.CAPEM()), "sign_in_url": idp.URL(), "sign_in_ca_pem": string(idp.CAPEM())}
	registrar := seedScopedTokenSubject(t, h.store, h.tenant, "cr072-sso-registrar", "access:targets.write", "secrets:read")
	if status, body := secretsReqKey(t, h.servedHarness, http.MethodPost, "/api/v1/access/targets", registrar, "a273-sso-register",
		map[string]any{"id": "a273-sso-console", "target_type": "webconsole", "account_secret": account, "allowed_roles": []string{account},
			"gateway_agent_id": gatewayID, "gateway_address": f.gatewayAddr, "web": route}); status != http.StatusCreated || !strings.Contains(string(body), idp.URL()) {
		t.Fatalf("register the single sign-on console = %d %s", status, body)
	}
	status, form := template("form-for-sso", map[string]any{"mode": "form", "login_path": "/login", "username_field": "username", "password_field": "password"})
	if status != http.StatusCreated {
		t.Fatalf("save a form template = %d", status)
	}
	wrong := request(form.ID)
	wrong["target_id"], wrong["request_id"] = "a273-sso-console", uuid.NewString()
	if status, body := secretsReqKey(t, h.servedHarness, http.MethodPost, "/api/v1/access/session-requests", f.requester, "a273-sso-form", wrong); status != http.StatusUnprocessableEntity ||
		!strings.Contains(string(body), "identity provider") {
		t.Fatalf("a form sign-in for a single sign-on console = %d %s", status, body)
	}
	status, sso := template("sso", map[string]any{"mode": "sso", "login_path": "/login", "username_field": "username", "password_field": "password"})
	if status != http.StatusCreated {
		t.Fatalf("save the single sign-on template = %d", status)
	}
	req := request(sso.ID)
	req["target_id"] = "a273-sso-console"
	session := servedPAMReviewedOpen(t, h.servedHarness, f.requester, f.reviewerOne, f.reviewerTwo, "a273-open-sso", req)
	if status, body := secretsReq(t, h.servedHarness, http.MethodGet, "/api/v1/approval-requests?status=consumed", f.reviewerOne, nil); status != http.StatusOK ||
		!strings.Contains(string(body), "pam-web-origin:"+console.URL()) ||
		!strings.Contains(string(body), "pam-web-sign-in-origin:"+idp.URL()) ||
		!strings.Contains(string(body), "pam-web-account-secret:"+account) {
		t.Fatalf("CR-072: single sign-on review lacks the console, identity-provider origin or account reference: %d %s", status, body)
	}
	out, stop := f.connect(session.ID, session.Gateway.Ticket, a273OpenLine.MatchString)
	defer stop()
	capture := startA273Capture(t, a273OpenLine.FindStringSubmatch(out)[1])
	browser, base := a273Browser(t, a273OpenLine.FindStringSubmatch(out)[1], capture)
	bootstrapA273Browser(t, browser, base, out)
	a201Await(t, "the single sign-on console through the gateway", func() bool {
		resp, err := browser.Get(base + "/")
		if err != nil {
			return false
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode == http.StatusOK && strings.Contains(string(body), "Signed in as admin")
	})
	if idp.SignIns() != 1 || console.SignIns() != 1 {
		t.Fatalf("sign-ins: provider %d, console %d", idp.SignIns(), console.SignIns())
	}
	local, _ := url.Parse(base)
	if cookies := browser.Jar.Cookies(local); len(cookies) != 1 || cookies[0].Name != "trstctl_tunnel" {
		t.Fatalf("the browser holds cookies beyond its local tunnel capability: %v", cookies)
	}
	seen := capture.seen()
	for _, leak := range append(append([]string{a273ConsolePassword, idp.URL(), strings.TrimPrefix(idp.URL(), "https://"), infratest.OIDCSessionCookie,
		infratest.SSOConsoleSessionCookie}, idp.SessionCookies()...), console.SessionCookies()...) {
		if bytes.Contains(seen, []byte(leak)) {
			t.Fatalf("the browser's traffic carries %q", leak)
		}
	}
	registered, err := h.store.GetPAMTarget(f.ctx, h.tenant, "webconsole", "a273-sso-console")
	if err != nil {
		t.Fatalf("CR-072: lookup target registrar: %v", err)
	}
	if registered.RegisteredBy != "cr072-sso-registrar" {
		t.Fatalf("CR-072: target registrar was not preserved for redemption: actor=%q", registered.RegisteredBy)
	}
	before, err := h.srv.pam.gatewaySessionCredential(f.ctx, h.tenant, session.ID)
	secret.Wipe(before)
	if err != nil || len(before) == 0 {
		t.Fatalf("CR-072: authorized registrar's account was not redeemable: %v", err)
	}
	tokens, err := h.store.ListAPITokensPage(f.ctx, h.tenant, store.ZeroUUID, "cr072-sso-registrar", false, 10)
	if err != nil || len(tokens) != 1 {
		t.Fatalf("CR-072: registrar's active token inventory count=%d err=%v", len(tokens), err)
	}
	if err := h.srv.orch.RevokeAPIToken(f.ctx, h.tenant, tokens[0].ID, "CR-072 registrar read authority removed"); err != nil {
		t.Fatalf("CR-072: revoke registrar token: %v", err)
	}
	after, err := h.srv.pam.gatewaySessionCredential(f.ctx, h.tenant, session.ID)
	secret.Wipe(after)
	if err == nil {
		t.Fatal("CR-072: gateway redeemed a vaulted account after its target registrar lost read authority")
	}
	if status, body := secretsReqKey(t, h.servedHarness, http.MethodPost, "/api/v1/access/sessions/"+session.ID+"/terminate", f.operator, "a273-terminate-sso",
		map[string]any{"reason": "A273-O1 proof complete"}); status != http.StatusAccepted {
		t.Fatalf("terminate the single sign-on session = %d %s", status, body)
	}
}
