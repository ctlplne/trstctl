// SPDX-License-Identifier: LicenseRef-trstctl-EE

package enterpriseauth

import (
	"context"
	"errors"
	"net/http"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/auth"
)

const (
	testTenant     = "11111111-1111-1111-1111-111111111111"
	testOIDCIssuer = "https://idp.example.test"
)

// authFixture is a sign-in configuration whose SAML and LDAP answers a test
// sets itself, in place of an identity provider.
type authFixture struct {
	api.AuthConfig

	SAMLEnabled              bool
	SAMLLoginRedirect        func(string) (string, string, error)
	SAMLFreshLoginRedirect   func(string) (string, string, error)
	VerifySAMLResponse       func(*http.Request, []string) (auth.Claims, error)
	ResolveSAMLTenant        func(auth.Claims) (string, []string, error)
	SAMLSingleLogout         bool
	VerifySAMLLogoutResponse func(*http.Request, string) error
	VerifySAMLLogoutRequest  func(*http.Request) (auth.SAMLLogoutRequest, error)

	LDAPEnabled     bool
	VerifyLDAPLogin func(context.Context, string, []byte) (auth.Claims, error)
}

// config is the fixture as the API takes it, with the ways built as Build does.
func (f authFixture) config() api.AuthConfig {
	out := f.AuthConfig
	if f.SAMLEnabled || f.VerifySAMLResponse != nil {
		resolve := f.ResolveSAMLTenant
		if resolve == nil {
			resolve = f.ResolveTenant
		}
		way := &samlSignIn{
			base: f.AuthConfig, loginRedirect: f.SAMLLoginRedirect, freshLoginRedirect: f.SAMLFreshLoginRedirect, verify: f.VerifySAMLResponse,
			resolveTenant: resolve, singleLogout: f.SAMLSingleLogout,
			verifyLogoutResponse: f.VerifySAMLLogoutResponse, verifyLogoutRequest: f.VerifySAMLLogoutRequest,
			replay: newSAMLReplayCache(), logoutSlots: make(chan struct{}, samlLogoutSlotCount),
		}
		out.Ways = append(out.Ways, way.way())
	}
	if f.LDAPEnabled {
		way := &ldapSignIn{base: f.AuthConfig, verify: f.VerifyLDAPLogin, resolveTenant: f.ResolveTenant, accounts: newLDAPAccountThrottle()}
		out.Ways = append(out.Ways, way.way())
	}
	return out
}

func authConfig() (authFixture, *auth.SessionIssuer) {
	sessions := auth.NewSessionIssuer([]byte("test-secret-0123456789abcdef0123"), time.Hour)
	cfg := authFixture{AuthConfig: api.AuthConfig{
		OIDCEndpoints: func(context.Context) (string, bool, error) {
			return testOIDCIssuer + "/authorize", false, nil
		},
		ClientID:           "trstctl-ui",
		RedirectURI:        "https://app.example.test/auth/callback",
		DefaultTenant:      testTenant,
		AllowDefaultTenant: true,
		Exchange: func(context.Context, string, string) (string, error) {
			return "", errors.New("this fixture completes no OIDC sign-in")
		},
		ResolveTenant: auth.TenantMapper{DefaultTenant: testTenant, DefaultRoles: []string{"admin"}, AllowDefault: true}.ResolveTenant,
		Sessions:      sessions,
		// Production serves browser sign-in over TLS, with the __Host- cookie.
		Secure: true,
	}}
	return cfg, sessions
}

func cookieValue(cookies []*http.Cookie, name string) string {
	for _, c := range cookies {
		if c.Name == name {
			return c.Value
		}
	}
	return ""
}
