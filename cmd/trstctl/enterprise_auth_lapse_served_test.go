// SPDX-License-Identifier: BUSL-1.1

//go:build !trstctl_core

package main

import (
	"context"
	"encoding/xml"
	"html"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/crewjam/saml"
	crewjamsamlsp "github.com/crewjam/saml/samlsp"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/samltest"
	"trstctl.com/trstctl/internal/eventstest/serving"
	"trstctl.com/trstctl/internal/license"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/server"
)

// lapseIdP is an identity provider that signs in one person on its own start
// page.
type lapseIdP struct {
	srv       *httptest.Server
	idp       *saml.IdentityProvider
	spMeta    string
	spID      string
	principal string
}

func newLapseIdP(t *testing.T) *lapseIdP {
	t.Helper()
	key, cert, err := samltest.NewIdentityProviderMaterial("trstctl-lapse-idp")
	if err != nil {
		t.Fatal(err)
	}
	p := &lapseIdP{principal: "alice@example.test"}
	p.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.idp.ServeIDPInitiated(w, r, p.spID, "")
	}))
	t.Cleanup(p.srv.Close)
	at := func(path string) url.URL {
		u, err := url.Parse(p.srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		return *u
	}
	p.idp = &saml.IdentityProvider{
		Certificate: cert, Key: key, MetadataURL: at("/metadata"), SSOURL: at("/sso"),
		ServiceProviderProvider: p, SessionProvider: p,
	}
	return p
}

func (p *lapseIdP) GetSession(http.ResponseWriter, *http.Request, *saml.IdpAuthnRequest) *saml.Session {
	now := time.Now()
	return &saml.Session{ID: "session-1", CreateTime: now, ExpireTime: now.Add(time.Hour), NameID: p.principal, UserEmail: p.principal, UserName: p.principal}
}

func (p *lapseIdP) GetServiceProvider(_ *http.Request, id string) (*saml.EntityDescriptor, error) {
	if id != p.spID {
		return nil, os.ErrNotExist
	}
	resp, err := http.Get(p.spMeta)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	return crewjamsamlsp.ParseMetadata(body)
}

// An organization that signs in through SAML keeps doing so after its license
// ends; only new provisioning through SCIM is refused. With no license at all the
// program refuses the company sign-in settings with one sentence.
func TestServedSAMLSignInSurvivesALapsedLicense(t *testing.T) {
	if testing.Short() {
		t.Skip("starts an embedded PostgreSQL; skipped in -short")
	}
	ctx := context.Background()
	const tenant = "11111111-1111-4111-8111-111111111111"
	st := evaluationBrokerDB.Open(t)
	log, _ := serving.NewLocalSource(t, st, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir(), SyncAlways: true}).Open(t)
	if err := orchestrator.NewOrchestrator(log, st, orchestrator.NewOutbox(st)).RegisterTenant(ctx, tenant, "Lapsed", "register-lapsed"); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	base := "http://" + ln.Addr().String()
	idp := newLapseIdP(t)
	metadata, err := xml.MarshalIndent(idp.idp.Metadata(), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	cfg.Auth.SAML = config.SAML{
		Enabled: true, EntityID: base + "/auth/saml/metadata", MetadataURL: base + "/auth/saml/metadata", ACSURL: base + "/auth/saml/acs",
		IDPMetadataXML: string(metadata), SessionSecretFile: t.TempDir() + "/saml.secret", SessionTTL: "1h", LoginRedirect: "/", EmailAttribute: "email",
		TenantMappings: []config.TenantMapping{{Subject: idp.principal, TenantID: tenant, Roles: []string{"admin"}}},
	}
	idp.spID, idp.spMeta = cfg.Auth.SAML.EntityID, cfg.Auth.SAML.MetadataURL

	if err := attachEE(ctx, cfg, slog.Default(), license.Community(), &server.Deps{}); err == nil ||
		err.Error() != "SAML, LDAP and SCIM login require an Enterprise license." {
		t.Fatalf("no license = %v, want the one refusal", err)
	}

	lapsed := signedLocalLicense(t, license.TierEnterprise, time.Now().Add(-60*24*time.Hour))
	if got := lapsed.Mode(license.FeatureEnterpriseSSO); got != license.ModeReadOnly {
		t.Fatalf("lapsed license mode = %v, want read only", got)
	}
	deps := server.Deps{Store: st, Log: log, SAML: cfg.Auth.SAML}
	if err := attachEE(ctx, cfg, slog.Default(), lapsed, &deps); err != nil {
		t.Fatalf("attach with a lapsed license: %v", err)
	}
	srv, err := server.Build(ctx, deps)
	if err != nil {
		t.Fatalf("start with a lapsed license: %v", err)
	}
	defer func() { _ = srv.Shutdown(context.Background()) }()
	httpSrv := &http.Server{Handler: srv.Handler(), ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = httpSrv.Serve(ln) }()
	defer func() { _ = httpSrv.Close() }()

	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	read := func(resp *http.Response, err error) (int, []byte) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, body
	}
	if status, body := read(client.Get(base + "/auth/methods")); status != http.StatusOK || !strings.Contains(string(body), `"saml":true`) {
		t.Fatalf("/auth/methods = %d %s, want SAML offered", status, body)
	}
	status, form := read(client.Get(idp.srv.URL + "/start"))
	response := regexp.MustCompile(`name="SAMLResponse" value="([^"]*)"`).FindSubmatch(form)
	if status != http.StatusOK || len(response) != 2 {
		t.Fatalf("identity provider = %d %s, want a signed answer", status, form)
	}
	if status, body := read(client.PostForm(base+"/auth/saml/acs", url.Values{"SAMLResponse": {html.UnescapeString(string(response[1]))}})); status != http.StatusFound {
		t.Fatalf("SAML sign-in = %d %s, want a session", status, body)
	}
	if status, body := read(client.Get(base + "/auth/me")); status != http.StatusOK || !strings.Contains(string(body), tenant) {
		t.Fatalf("/auth/me = %d %s, want the signed-in person of the organization", status, body)
	}
	if status, body := read(client.Post(base+"/scim/v2/Users", "application/scim+json", strings.NewReader(`{}`))); status != http.StatusForbidden || !strings.Contains(string(body), "license") {
		t.Fatalf("SCIM write under a lapsed license = %d %s, want the license refusal", status, body)
	}
}
