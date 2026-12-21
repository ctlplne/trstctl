// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"strings"
	"testing"
)

// The directory CA file and StartTLS bind from the environment, and StartTLS
// is refused on an ldaps:// URL, which is TLS from the first byte.
func TestLDAPCAFileAndStartTLSBindAndValidate(t *testing.T) {
	env := map[string]string{
		"TRSTCTL_AUTH_LDAP_CA_FILE":   "/etc/trstctl/directory-ca.pem",
		"TRSTCTL_AUTH_LDAP_START_TLS": "true",
	}
	cfg := Default()
	cfg.applyEnv(func(k string) string { return env[k] })
	if cfg.Auth.LDAP.CAFile != "/etc/trstctl/directory-ca.pem" || !cfg.Auth.LDAP.StartTLS {
		t.Fatalf("LDAP TLS settings did not bind: %+v", cfg.Auth.LDAP)
	}
	sessionKeyPath := "/var/lib/trstctl/ldap-session.key"
	l := LDAP{Enabled: true, URL: "ldaps://dc1.example.test", SessionSecretFile: sessionKeyPath, StartTLS: true}
	if err := l.ValidateEnabled(); err == nil || !strings.Contains(err.Error(), "start_tls") {
		t.Fatalf("start_tls with ldaps:// = %v, want a refusal", err)
	}
	l.URL = "ldap://dc1.example.test"
	if err := l.ValidateEnabled(); err != nil && (strings.Contains(err.Error(), "start_tls") || strings.Contains(err.Error(), "plaintext")) {
		t.Fatalf("start_tls with ldap:// = %v", err)
	}
	l.StartTLS = false
	if err := l.ValidateEnabled(); err == nil || !strings.Contains(err.Error(), "plaintext") {
		t.Fatalf("plain ldap:// to a remote directory = %v, want a refusal", err)
	}
}
