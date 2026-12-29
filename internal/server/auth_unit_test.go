// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	"trstctl.com/trstctl/internal/config"
)

// TestBuildOIDCAuthDisabledIsNoOp: with OIDC disabled, no auth option is produced
// (the binary keeps token-only auth, exactly as before EXC-WIRE-01).
func TestBuildOIDCAuthDisabledIsNoOp(t *testing.T) {
	opt, err := buildOIDCAuth(config.OIDC{Enabled: false}, false, nil)
	if err != nil {
		t.Fatalf("disabled OIDC: %v", err)
	}
	if opt != nil {
		t.Fatal("disabled OIDC must produce no auth option")
	}
}

// TestBuildOIDCAuthEnabledFailsClosed: an enabled-but-misconfigured OIDC block makes
// Build fail closed rather than serving a half-wired login.
func TestBuildOIDCAuthEnabledFailsClosed(t *testing.T) {
	// Enabled but missing essentials (no issuer/endpoints/jwks/secret/tenant mapping).
	_, err := buildOIDCAuth(config.OIDC{Enabled: true}, false, nil)
	if err == nil {
		t.Fatal("enabled-but-misconfigured OIDC must fail closed in Build")
	}
}

// TestSessionSecretPersistsAcrossRestart: the session secret is created once and
// reloaded byte-for-byte, so a restart does not log users out (and HA replicas share
// one secret). It is >= 32 bytes (the HMAC strength floor).
func TestSessionSecretPersistsAcrossRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "session.secret")
	first, err := loadOrCreateSessionSecret(path)
	if err != nil {
		t.Fatalf("create session secret: %v", err)
	}
	if len(first) < 32 {
		t.Fatalf("session secret is %d bytes, want >= 32", len(first))
	}
	second, err := loadOrCreateSessionSecret(path)
	if err != nil {
		t.Fatalf("reload session secret: %v", err)
	}
	if !bytes.Equal(first, second) {
		t.Fatal("session secret changed across reload; a restart would invalidate live sessions")
	}
}

func TestSessionSecretRejectsUnsafeExistingFileMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "session.secret")
	if err := os.WriteFile(path, bytes.Repeat([]byte{0x55}, 32), 0o644); err != nil { // #nosec G306 -- fixture file in a test tempdir; the mode is part of the fixture (CWE-276)
		t.Fatal(err)
	}
	if _, err := loadOrCreateSessionSecret(path); err == nil {
		t.Fatal("loadOrCreateSessionSecret accepted an unsafe existing file mode")
	}
}

func TestOIDCExchangeSendsStoredConfidentialClientSecret(t *testing.T) {
	var posted []byte
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatalf("read token request: %v", err)
		}
		posted = append([]byte(nil), body...)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id_token":"id-token-from-confidential-client"}`))
	}))
	t.Cleanup(idp.Close)
	settings := config.OIDC{
		AuthEndpoint:  idp.URL,
		TokenEndpoint: idp.URL,
		JWKSURL:       idp.URL,
		RedirectURI:   "https://app.example.test/auth/callback",
		ClientID:      "trstctl-ui",
	}
	provider, err := newOIDCProvider(settings, idp.Client())
	if err != nil {
		t.Fatal(err)
	}
	exchange := oidcExchange(settings, provider, idp.Client(), func(context.Context) ([]byte, error) {
		return []byte("stored-confidential-secret"), nil
	})

	idToken, err := exchange(context.Background(), "good-code", "pkce-verifier")
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	if idToken != "id-token-from-confidential-client" { // #nosec G101 -- fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798)
		t.Fatalf("id_token = %q", idToken)
	}
	form, err := url.ParseQuery(string(posted))
	if err != nil {
		t.Fatalf("parse token request body: %v", err)
	}
	if got := form.Get("client_secret"); got != "stored-confidential-secret" {
		t.Fatalf("client_secret = %q, want stored confidential secret", got)
	}
	if got := form.Get("client_id"); got != "trstctl-ui" {
		t.Fatalf("client_id = %q", got)
	}
}

func TestBuildOIDCClientSecretSourceRequiresStoreAndKEK(t *testing.T) {
	o := config.OIDC{ClientSecretTenant: "tenant-a", ClientSecretRef: "primary"}
	if _, err := buildOIDCClientSecretSource(o, nil, nil); err == nil {
		t.Fatal("stored OIDC client secret without store/KEK must fail closed")
	}
}
