// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"strings"
	"testing"
)

// fullOIDC returns a minimal, valid enabled OIDC block (loopback endpoints so the
// https check's loopback exemption applies).
func fullOIDC() OIDC {
	return OIDC{ // #nosec G101 -- fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798)
		Enabled:           true,
		Issuer:            "https://idp.example.com",
		ClientID:          "trstctl-ui",
		AuthEndpoint:      "https://idp.example.com/authorize",
		TokenEndpoint:     "https://idp.example.com/token",
		RedirectURI:       "https://app.example.com/auth/callback",
		JWKSJSON:          `{"keys":[]}`,
		SessionSecretFile: "/var/lib/trstctl/session.secret",
		TenantClaim:       "tenant",
		ClaimIsTenant:     true,
	}
}

// TestOIDCDisabledNeedsNoConfig: a disabled OIDC block never blocks startup.
func TestOIDCDisabledNeedsNoConfig(t *testing.T) {
	c := Default()
	c.Auth.OIDC = OIDC{Enabled: false} // entirely unconfigured
	if err := c.Validate(); err != nil {
		t.Fatalf("disabled OIDC must not fail validation: %v", err)
	}
}

// TestOIDCEnabledFailsClosed: an enabled-but-misconfigured OIDC block is a hard
// startup error (the fail-closed gate). Each missing essential is rejected.
func TestOIDCEnabledFailsClosed(t *testing.T) {
	cases := map[string]func(o *OIDC){
		"missing issuer":    func(o *OIDC) { o.Issuer = "" },
		"missing client_id": func(o *OIDC) { o.ClientID = "" },
		"no auth_endpoint and an issuer without https":          func(o *OIDC) { o.AuthEndpoint, o.Issuer = "", "http://idp.example.com" },
		"no token_endpoint and an issuer without https":         func(o *OIDC) { o.TokenEndpoint, o.Issuer = "", "http://idp.example.com" },
		"explicit endpoints and an http issuer on another host": func(o *OIDC) { o.Issuer = "http://idp.example.com" },
		"no keys and an issuer that is no URL":                  func(o *OIDC) { o.JWKSJSON, o.Issuer = "", "idp.example.com" },
		"pinned and published keys":                             func(o *OIDC) { o.JWKSURL = "https://idp.example.com/keys" },
		"published keys without https":                          func(o *OIDC) { o.JWKSJSON, o.JWKSURL = "", "http://idp.example.com/keys" },
		"missing redirect_uri":                                  func(o *OIDC) { o.RedirectURI = "" },
		"missing session secret":                                func(o *OIDC) { o.SessionSecretFile = "" },
		"non-https endpoint":                                    func(o *OIDC) { o.AuthEndpoint = "http://idp.example.com/authorize" },
		"secret and secret ref both set": func(o *OIDC) {
			o.ClientSecret = []byte("legacy-secret")
			o.ClientSecretTenant = "tenant-a"
			o.ClientSecretRef = "primary"
		},
		"secret ref missing tenant": func(o *OIDC) {
			o.ClientSecretTenant = ""
			o.ClientSecretRef = "primary"
		},
		"secret tenant missing ref": func(o *OIDC) {
			o.ClientSecretTenant = "tenant-a"
			o.ClientSecretRef = ""
		},
		"stored secret ref missing tenant": func(o *OIDC) { o.ClientSecretRef = "secret://sso/oidc" },
		"malformed stored secret ref": func(o *OIDC) {
			o.ClientSecretTenant = "tenant-a"
			o.ClientSecretRef = "secret://sso//oidc"
		},
		"file secret ref without a path": func(o *OIDC) { o.ClientSecretRef = "file:" },
		"no tenant mapping at all": func(o *OIDC) {
			o.TenantClaim = ""
			o.ClaimIsTenant = false
			o.TenantMappings = nil
			o.AllowDefaultTenant = false
		},
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			c := Default()
			o := fullOIDC()
			mut(&o)
			c.Auth.OIDC = o
			if err := c.Validate(); err == nil {
				t.Fatalf("%s: enabled OIDC must fail validation (fail closed)", name)
			}
		})
	}
}

// TestOIDCEnabledValidPasses: a fully-configured enabled block validates.
func TestOIDCEnabledValidPasses(t *testing.T) {
	c := Default()
	c.Auth.OIDC = fullOIDC()
	if err := c.Validate(); err != nil {
		t.Fatalf("fully configured OIDC must validate: %v", err)
	}
}

// TestOIDCLoopbackHTTPAllowed: an http endpoint on a loopback host is permitted
// (RFC 8252 native-app loopback), so a local/dev IdP works, while http on a
// non-loopback host is rejected.
func TestOIDCLoopbackHTTPAllowed(t *testing.T) {
	c := Default()
	o := fullOIDC()
	o.Issuer = "http://127.0.0.1:9000"
	o.AuthEndpoint = "http://127.0.0.1:9000/authorize"
	o.TokenEndpoint = "http://127.0.0.1:9000/token"
	o.RedirectURI = "http://127.0.0.1:8443/auth/callback"
	c.Auth.OIDC = o
	if err := c.Validate(); err != nil {
		t.Fatalf("loopback http endpoints must be allowed: %v", err)
	}

	o.AuthEndpoint = "http://idp.public.example/authorize" // non-loopback http
	c.Auth.OIDC = o
	if err := c.Validate(); err == nil {
		t.Fatal("http on a non-loopback host must be rejected")
	}
}

// TestOIDCEnvOverlay: the scalar OIDC knobs overlay from the environment.
func TestOIDCEnvOverlay(t *testing.T) {
	env := map[string]string{ // #nosec G101 -- fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798)
		"TRSTCTL_AUTH_OIDC_ENABLED":                                        "true",
		"TRSTCTL_AUTH_OIDC_ISSUER":                                         "https://idp.env.example",
		"TRSTCTL_AUTH_OIDC_AUTHORIZATION_RESPONSE_ISS_PARAMETER_SUPPORTED": "true",
		"TRSTCTL_AUTH_OIDC_CLIENT_ID":                                      "env-client",
		"TRSTCTL_AUTH_OIDC_CLIENT_SECRET_TENANT":                           "tenant-a",
		"TRSTCTL_AUTH_OIDC_CLIENT_SECRET_REF":                              "primary",
		"TRSTCTL_AUTH_OIDC_AUTH_ENDPOINT":                                  "https://idp.env.example/authorize",
		"TRSTCTL_AUTH_OIDC_TOKEN_ENDPOINT":                                 "https://idp.env.example/token",
		"TRSTCTL_AUTH_OIDC_REDIRECT_URI":                                   "https://app.env.example/auth/callback",
		"TRSTCTL_AUTH_OIDC_JWKS_FILE":                                      "/etc/trstctl/jwks.json",
		"TRSTCTL_AUTH_OIDC_SESSION_SECRET_FILE":                            "/etc/trstctl/session.secret",
		"TRSTCTL_AUTH_OIDC_TENANT_CLAIM":                                   "org",
		"TRSTCTL_AUTH_OIDC_CLAIM_IS_TENANT":                                "true",
	}
	cfg, err := Load(func(k string) string { return env[k] })
	if err != nil {
		t.Fatalf("Load with OIDC env: %v", err)
	}
	o := cfg.Auth.OIDC
	if !o.Enabled || o.Issuer != "https://idp.env.example" || o.ClientID != "env-client" ||
		!o.AuthorizationResponseIssParamSupported || o.ClientSecretTenant != "tenant-a" ||
		o.ClientSecretRef != "primary" || o.TenantClaim != "org" || !o.ClaimIsTenant {
		t.Fatalf("OIDC env overlay did not apply: %+v", o)
	}
	if !strings.HasSuffix(o.SessionSecretFile, "session.secret") {
		t.Errorf("session secret file = %q", o.SessionSecretFile)
	}
}

// The client secret can come from a workspace's own secret store or from a
// private file, like every other client_secret_ref.
func TestOIDCClientSecretReferencesValidate(t *testing.T) {
	for name, mut := range map[string]func(o *OIDC){
		"stored secret": func(o *OIDC) {
			o.ClientSecretTenant = "11111111-1111-1111-1111-111111111111"
			o.ClientSecretRef = "secret://sso/oidc-client"
		},
		"pinned stored secret": func(o *OIDC) {
			o.ClientSecretTenant = "11111111-1111-1111-1111-111111111111"
			o.ClientSecretRef = "secret://sso/oidc-client?version=2"
		},
		"private file": func(o *OIDC) { o.ClientSecretRef = "file:/run/secrets/oidc-client" },
	} {
		t.Run(name, func(t *testing.T) {
			c := Default()
			o := fullOIDC()
			mut(&o)
			c.Auth.OIDC = o
			if err := c.Validate(); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
		})
	}
}

// The issuer, the client and the callback are enough: the provider publishes the
// rest. A sign-in method without its own session secret shares the installation's.
func TestOIDCNeedsOnlyWhatTheProviderCannotSay(t *testing.T) {
	env := map[string]string{ // #nosec G101 -- setting names and example addresses; no credential value present (CWE-798)
		"TRSTCTL_AUTH_OIDC_ENABLED":        "true",
		"TRSTCTL_AUTH_OIDC_ISSUER":         "https://idp.example.com",
		"TRSTCTL_AUTH_OIDC_CLIENT_ID":      "trstctl-ui",
		"TRSTCTL_AUTH_OIDC_REDIRECT_URI":   "https://app.example.com/auth/callback",
		"TRSTCTL_AUTH_OIDC_TENANT_CLAIM":   "tenant",
		"TRSTCTL_AUTH_SESSION_SECRET_FILE": "/etc/trstctl/session/session.secret",
	}
	cfg, err := Load(func(key string) string { return env[key] })
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Auth.OIDC.SessionSecretFile; got != "/etc/trstctl/session/session.secret" {
		t.Fatalf("session secret = %q, want the installation's", got)
	}
	env["TRSTCTL_AUTH_OIDC_SESSION_SECRET_FILE"] = "/var/lib/trstctl/oidc.secret"
	if cfg, err = Load(func(key string) string { return env[key] }); err != nil || cfg.Auth.OIDC.SessionSecretFile != "/var/lib/trstctl/oidc.secret" {
		t.Fatalf("session secret = %q (%v), want the configured one", cfg.Auth.OIDC.SessionSecretFile, err)
	}
}
