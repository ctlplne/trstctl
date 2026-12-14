// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"fmt"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/secretfile"
)

// The bundled database creates state on its first open and the external
// database may migrate immediately. Reject invalid local destinations before
// either happens. Only inspect paths used by the configured startup mode.
func checkStartupDestinations(cfg *config.Config) error {
	a := cfg.Auth
	useLocalSession := a.Local.Enabled && !a.OIDC.Enabled && !a.SAML.Enabled && !a.LDAP.Enabled && !a.Kerberos.Enabled && !a.NTLM.Enabled
	for _, file := range []struct {
		field, path string
		enabled     bool
	}{
		{"secrets.kek_file", cfg.Secrets.KEKFile, true},
		{"secrets.auth_secret_file", cfg.Secrets.AuthSecretFile, cfg.Secrets.EnableAPI && cfg.Secrets.AuthSecretFile != ""},
		{"signer.auth_secret_file", cfg.Signer.AuthSecretFile, cfg.Signer.AuthTokenCommand == "" && cfg.Signer.AllowCoResidentAuthorizer},
		{"auth.session_secret_file", cfg.EffectiveAuthSessionSecretFile(), useLocalSession},
		{"auth.oidc.session_secret_file", a.OIDC.SessionSecretFile, a.OIDC.Enabled},
		{"auth.saml.session_secret_file", a.SAML.SessionSecretFile, a.SAML.Enabled},
		{"auth.ldap.session_secret_file", a.LDAP.SessionSecretFile, a.LDAP.Enabled},
		{"auth.kerberos.session_secret_file", a.Kerberos.SessionSecretFile, a.Kerberos.Enabled},
		{"auth.ntlm.session_secret_file", a.NTLM.SessionSecretFile, a.NTLM.Enabled},
	} {
		if !file.enabled {
			continue
		}
		if err := secretfile.CheckDestination(file.path); err != nil {
			return fmt.Errorf("startup stopped before opening PostgreSQL. Check %s: %w", file.field, err)
		}
	}
	return nil
}
