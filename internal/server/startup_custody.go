// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"fmt"
	"os"
	"path/filepath"

	"trstctl.com/trstctl/internal/approvalauthority"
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

// CheckAuthorizationSecretOutOfReach refuses a control plane that asks an
// approval authority and can also read the secret that the signer trusts: it,
// or whoever takes it over, would approve its own signatures. It looks where the
// setting points and beside the control plane's own keys and certificates, where
// a shared folder puts it. A child signer runs as the same account, so there
// the secret is always in reach; that is named as an evaluation setting.
func CheckAuthorizationSecretOutOfReach(cfg *config.Config) error {
	authority := cfg.Signer.Authority
	if !authority.Configured() || cfg.Signer.Mode != config.SignerExternal {
		return nil
	}
	places := []string{cfg.Signer.AuthSecretFile}
	for _, own := range []string{
		cfg.Secrets.KEKFile, cfg.EffectiveAuthSessionSecretFile(), cfg.Server.TLS.CertFile, cfg.Server.TLS.KeyFile,
		cfg.NATS.EventAuthKeyFile, cfg.NATS.TLSKeyFile, cfg.Signer.MTLSCertFile, cfg.Signer.MTLSKeyFile,
		authority.CertFile, authority.KeyFile,
		// The authority's files usually sit in a folder of their own, inside
		// the folder with the others.
		filepath.Dir(authority.CertFile),
	} {
		if own != "" {
			places = append(places, filepath.Join(filepath.Dir(own), filepath.Base(approvalauthority.SecretFile)))
		}
	}
	for _, path := range places {
		if readableFile(path) {
			return fmt.Errorf("the control plane can read the signer's authorization secret at %s, so it could approve its own signatures "+
				"without the approval authority. Keep that file only with the signer and the authority: remove it or its mount here. "+
				"If this is the secret that the signer uses, make a new one. See %s", path, config.ProductionGuide)
		}
	}
	return nil
}

func readableFile(path string) bool {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	file, err := os.Open(path) // #nosec G304 -- a fixed name in folders that the operator configured (CWE-22)
	if err != nil {
		return false
	}
	_ = file.Close()
	return true
}
