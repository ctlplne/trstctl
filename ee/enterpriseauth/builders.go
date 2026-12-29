// SPDX-License-Identifier: LicenseRef-trstctl-EE

package enterpriseauth

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
	"trstctl.com/trstctl/internal/netsec"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/auth"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/mtls"
	cryptosamlsp "trstctl.com/trstctl/internal/crypto/samlsp"
	"trstctl.com/trstctl/internal/crypto/secretfile"
	"trstctl.com/trstctl/internal/editionseam"
	"trstctl.com/trstctl/internal/store"
)

// Build constructs tenant SAML, LDAP and SCIM only after the licensed attach seam
// supplies this factory. Core provides the durable browser-session issuer.
func Build(d editionseam.TenantAuthDeps) (editionseam.TenantAuthConfig, error) {
	var out editionseam.TenantAuthConfig
	if (d.SAML.Enabled || d.LDAP.Enabled || d.Kerberos.Enabled || d.NTLM.Enabled) && d.NewSessionIssuer == nil {
		return out, errors.New("enterprise auth requires the core browser-session issuer")
	}
	saml, err := buildSAMLSignIn(d.Store, d.SAML, d.Secure, d.NewSessionIssuer, d.SAMLEncryptionCertDER, d.SAMLEncryptionKeyPKCS8)
	if err != nil {
		return out, err
	}
	if saml != nil {
		out.Ways = append(out.Ways, saml.way())
	}
	ldap, err := buildLDAPSignIn(d.LDAP, d.Secure, d.NewSessionIssuer)
	if err != nil {
		return out, err
	}
	if ldap != nil {
		out.Ways = append(out.Ways, ldap.way())
	}
	kerberos, err := buildKerberosSignIn(d.Kerberos, d.Secure, d.NewSessionIssuer)
	if err != nil {
		return out, err
	}
	if kerberos != nil {
		out.Ways = append(out.Ways, kerberos.way())
	}
	ntlm, err := buildNTLMSignIn(d.NTLM, d.Secure, d.NewSessionIssuer)
	if err != nil {
		return out, err
	}
	if ntlm != nil {
		out.Ways = append(out.Ways, ntlm.way())
	}
	out.LDAPWriteback, err = buildLDAPWritebackConfig(d.LDAP)
	if err != nil {
		return out, err
	}
	out.SCIM, err = buildSCIMConfig(d.SCIM)
	if err != nil {
		return out, err
	}
	if out.SCIM != nil && out.SCIM.NewWriteback != nil {
		tenants := map[string]bool{}
		for _, token := range out.SCIM.Tokens {
			if strings.TrimSpace(token.WritebackEndpoint) != "" {
				tenants[strings.TrimSpace(token.TenantID)] = true
			}
		}
		out.SCIM.MemberChanged = scimWritebackQueue(d.Store, tenants)
	}
	return out, nil
}

func buildSAMLSignIn(st *store.Store, s config.SAML, secure bool, newSessionIssuer func([]byte, time.Duration) *auth.SessionIssuer, encryptionCertDER, encryptionKeyPKCS8 []byte) (*samlSignIn, error) {
	if !s.Enabled {
		return nil, nil
	}
	if err := s.ValidateEnabled(); err != nil {
		return nil, fmt.Errorf("server: SAML login enabled but misconfigured (fail closed): %w", err)
	}
	metadata, err := loadSAMLMetadata(s)
	if err != nil {
		return nil, err
	}
	provider, err := cryptosamlsp.NewServiceProvider(cryptosamlsp.Config{
		EntityID:            s.EntityID,
		MetadataURL:         s.MetadataURL,
		ACSURL:              s.ACSURL,
		IDPMetadataXML:      metadata,
		ResponseBinding:     s.ResponseBinding,
		NewArtifactResolver: samlArtifactResolver,
		EncryptionCertDER:   encryptionCertDER,
		EncryptionKeyPKCS8:  encryptionKeyPKCS8,
		SingleLogout:        s.SingleLogout,
		SLOURL:              s.SLOURL,
		// C0292: with correlation required, an IdP-initiated response is
		// refused; without it, one that names a request still must match
		// this browser's own.
		RequireRequestCorrelation: s.RequireRequestCorrelation,
	})
	if err != nil {
		return nil, fmt.Errorf("server: configure SAML SP: %w", err)
	}
	secret, err := loadOrCreateNamedSessionSecret("auth.saml.session_secret_file", s.SessionSecretFile)
	if err != nil {
		return nil, err
	}
	ttl, err := s.SessionTTLDuration()
	if err != nil {
		return nil, fmt.Errorf("server: auth.saml.session_ttl: %w", err)
	}
	sessions := newSessionIssuer(secret, ttl)
	mapper := tenantMapperFromSAMLConfig(s)
	verifier := SAMLVerifier{
		Provider:         provider,
		SubjectAttribute: s.SubjectAttribute,
		EmailAttribute:   s.EmailAttribute,
		TenantClaim:      s.TenantClaim,
		GroupsClaim:      s.GroupsClaim,
	}
	return &samlSignIn{
		base: api.AuthConfig{
			TenantClaim:        s.TenantClaim,
			GroupsClaim:        s.GroupsClaim,
			ClaimIsTenant:      s.ClaimIsTenant,
			TenantMappings:     samlMappingsForAPI(s),
			AllowDefaultTenant: s.AllowDefaultTenant,
			DefaultTenant:      s.DefaultTenant,
			DefaultRoles:       s.DefaultRoles,
			Sessions:           sessions,
			LoginRedirect:      s.LoginRedirect,
			Secure:             secure,
		},
		loginRedirect: func(relayState string) (string, string, error) {
			redirect, err := verifier.LoginRedirect(relayState)
			if err != nil {
				return "", "", err
			}
			return redirect.URL, redirect.RequestID, nil
		},
		freshLoginRedirect: func(relayState string) (string, string, error) {
			redirect, err := verifier.FreshLoginRedirect(relayState)
			if err != nil {
				return "", "", err
			}
			return redirect.URL, redirect.RequestID, nil
		},
		verify:                 verifier.Verify,
		resolveTenant:          mapper.ResolveTenant,
		singleLogout:           s.SingleLogout,
		logoutRedirect:         verifier.LogoutRedirect,
		verifyLogoutResponse:   verifier.VerifyLogoutResponse,
		verifyLogoutRequest:    verifier.VerifyLogoutRequest,
		logoutResponseRedirect: verifier.LogoutResponseRedirect,
		metadata:               verifier.MetadataXML,
		replay:                 newSAMLReplayCache(),
		logoutSlots:            make(chan struct{}, samlLogoutSlotCount),
	}, nil
}

func buildLDAPSignIn(l config.LDAP, secure bool, newSessionIssuer func([]byte, time.Duration) *auth.SessionIssuer) (*ldapSignIn, error) {
	if !l.Enabled {
		return nil, nil
	}
	if err := l.ValidateEnabled(); err != nil {
		return nil, fmt.Errorf("server: LDAP login enabled but misconfigured (fail closed): %w", err)
	}
	var bindPassword []byte
	var err error
	if strings.TrimSpace(l.BindPasswordFile) != "" {
		bindPassword, err = secretfile.Load(l.BindPasswordFile)
		if err != nil {
			return nil, fmt.Errorf("server: read auth.ldap.bind_password_file %q: %w", l.BindPasswordFile, err)
		}
	}
	caPEM, err := readLDAPCAFile(l.CAFile, l.URL)
	if err != nil {
		return nil, err
	}
	secret, err := loadOrCreateNamedSessionSecret("auth.ldap.session_secret_file", l.SessionSecretFile)
	if err != nil {
		return nil, err
	}
	ttl, err := l.SessionTTLDuration()
	if err != nil {
		return nil, fmt.Errorf("server: auth.ldap.session_ttl: %w", err)
	}
	timeout, err := l.TimeoutDuration()
	if err != nil {
		return nil, fmt.Errorf("server: auth.ldap.timeout: %w", err)
	}
	sessions := newSessionIssuer(secret, ttl)
	mapper := tenantMapperFromLDAPConfig(l)
	verifier := LDAPVerifier{
		URL:                l.URL,
		CAPEM:              caPEM,
		StartTLS:           l.StartTLS,
		UserDNTemplate:     l.UserDNTemplate,
		BindDN:             l.BindDN,
		BindPassword:       bindPassword,
		UserSearchBaseDN:   l.UserSearchBaseDN,
		UserFilter:         l.UserFilter,
		GroupSearchBaseDN:  l.GroupSearchBaseDN,
		GroupFilter:        l.GroupFilter,
		GroupNameAttribute: l.GroupNameAttribute,
		EmailAttribute:     l.EmailAttribute,
		Timeout:            timeout,
		PasswordChangeMode: l.PasswordChange.Mode,
	}
	if l.NestedGroups.Enabled {
		verifier.NestedGroupsMode = l.NestedGroups.Mode
		if verifier.NestedGroupsMode == "" {
			verifier.NestedGroupsMode = config.LDAPNestedGroupsRecursive
		}
		verifier.NestedMaxDepth = l.NestedGroups.MaxDepth
		verifier.NestedGroupFilter = l.NestedGroups.GroupFilter
	}
	way := &ldapSignIn{
		base: api.AuthConfig{
			TenantMappings:     ldapMappingsForAPI(l),
			AllowDefaultTenant: l.AllowDefaultTenant,
			DefaultTenant:      l.DefaultTenant,
			DefaultRoles:       l.DefaultRoles,
			Sessions:           sessions,
			LoginRedirect:      l.LoginRedirect,
			Secure:             secure,
		},
		verify:        verifier.Verify,
		resolveTenant: mapper.ResolveTenant,
		accounts:      newLDAPAccountThrottle(),
		ask:           askDirectory(verifier.Lookup),
	}
	if l.PasswordChange.Enabled {
		way.changePassword = verifier.ChangePassword
	}
	return way, nil
}

func samlMappingsForAPI(s config.SAML) []api.AuthTenantMapping {
	out := make([]api.AuthTenantMapping, 0, len(s.TenantMappings))
	for _, m := range s.TenantMappings {
		out = append(out, api.AuthTenantMapping{
			Subject: m.Subject, Claim: m.Claim, Group: m.Group,
			TenantID: m.TenantID, Roles: append([]string(nil), m.Roles...),
		})
	}
	return out
}

func ldapMappingsForAPI(l config.LDAP) []api.AuthTenantMapping {
	out := make([]api.AuthTenantMapping, 0, len(l.TenantMappings))
	for _, m := range l.TenantMappings {
		out = append(out, api.AuthTenantMapping{
			Subject: m.Subject, Claim: m.Claim, Group: m.Group,
			TenantID: m.TenantID, Roles: append([]string(nil), m.Roles...),
		})
	}
	return out
}

func tenantMapperFromSAMLConfig(s config.SAML) auth.TenantMapper {
	mappings := make([]auth.TenantMapping, 0, len(s.TenantMappings))
	for _, m := range s.TenantMappings {
		mappings = append(mappings, auth.TenantMapping{
			Subject: m.Subject, Claim: m.Claim, Group: m.Group,
			TenantID: m.TenantID, Roles: m.Roles,
		})
	}
	return auth.TenantMapper{
		Mappings:      mappings,
		ClaimIsTenant: s.ClaimIsTenant,
		DefaultTenant: s.DefaultTenant,
		DefaultRoles:  s.DefaultRoles,
		AllowDefault:  s.AllowDefaultTenant,
	}
}

func tenantMapperFromLDAPConfig(l config.LDAP) auth.TenantMapper {
	mappings := make([]auth.TenantMapping, 0, len(l.TenantMappings))
	for _, m := range l.TenantMappings {
		mappings = append(mappings, auth.TenantMapping{
			Subject: m.Subject, Claim: m.Claim, Group: m.Group,
			TenantID: m.TenantID, Roles: m.Roles,
		})
	}
	return auth.TenantMapper{
		Mappings:      mappings,
		DefaultTenant: l.DefaultTenant,
		DefaultRoles:  l.DefaultRoles,
		AllowDefault:  l.AllowDefaultTenant,
	}
}

func loadSAMLMetadata(s config.SAML) (string, error) {
	switch {
	case strings.TrimSpace(s.IDPMetadataXML) != "":
		return s.IDPMetadataXML, nil
	case strings.TrimSpace(s.IDPMetadataFile) != "":
		data, err := os.ReadFile(s.IDPMetadataFile)
		if err != nil {
			return "", fmt.Errorf("server: read auth.saml.idp_metadata_file %q: %w", s.IDPMetadataFile, err)
		}
		return string(data), nil
	default:
		return "", errors.New("server: auth.saml requires idp_metadata_file or idp_metadata_xml")
	}
}

func loadOrCreateNamedSessionSecret(field, path string) ([]byte, error) {
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("server: %s is required to persist the session secret", field)
	}
	secret, err := secretfile.LoadOrCreate(path, func() ([]byte, error) {
		return crypto.RandomBytes(32)
	})
	if err != nil {
		return nil, fmt.Errorf("server: load session secret %q: %w", path, err)
	}
	if len(secret) < 32 {
		return nil, fmt.Errorf("server: session secret %q is too short (%d bytes); want >= 32", path, len(secret))
	}
	return secret, nil
}

// samlArtifactResolver is the back-channel client for SAML artifact
// resolution (A76): the IdP's endpoint is operator-declared metadata, so it is
// dialed under the same rule as every other configured endpoint (https, or
// plain http on a loopback host only).
func samlArtifactResolver(endpoint string) (*http.Client, error) {
	return netsec.OutboundClientForEndpoint(endpoint, 10*time.Second)
}

// buildLDAPWritebackConfig turns auth.ldap.writeback into the core's
// attachment (A83): every tenant the LDAP mapping can place a user in writes
// back to the one configured directory through its service account.
func buildLDAPWritebackConfig(l config.LDAP) (*api.LDAPWritebackConfig, error) {
	if !l.Enabled || !l.Writeback.Enabled {
		return nil, nil
	}
	if err := l.ValidateEnabled(); err != nil {
		return nil, fmt.Errorf("server: LDAP writeback enabled but misconfigured (fail closed): %w", err)
	}
	bindPassword, err := secretfile.Load(l.BindPasswordFile)
	if err != nil {
		return nil, fmt.Errorf("server: read auth.ldap.bind_password_file %q: %w", l.BindPasswordFile, err)
	}
	timeout, err := l.TimeoutDuration()
	if err != nil {
		return nil, fmt.Errorf("server: auth.ldap.timeout: %w", err)
	}
	tenants := map[string]string{}
	for _, m := range l.TenantMappings {
		if id := strings.TrimSpace(m.TenantID); id != "" {
			tenants[id] = l.Writeback.BaseDN
		}
	}
	if l.AllowDefaultTenant && strings.TrimSpace(l.DefaultTenant) != "" {
		tenants[strings.TrimSpace(l.DefaultTenant)] = l.Writeback.BaseDN
	}
	roleGroups := map[string]string{}
	for role, dn := range l.Writeback.RoleGroups {
		roleGroups[strings.TrimSpace(role)] = strings.TrimSpace(dn)
	}
	caPEM, err := readLDAPCAFile(l.CAFile, l.URL)
	if err != nil {
		return nil, err
	}
	target := ldapWritebackTarget{URL: l.URL, Trust: ldapTrust{CAPEM: caPEM, StartTLS: l.StartTLS}, BindDN: l.BindDN, BindPassword: bindPassword, Timeout: timeout, RoleGroups: roleGroups}
	targets := map[string]ldapWritebackTarget{}
	for tenant := range tenants {
		targets[tenant] = target
	}
	return &api.LDAPWritebackConfig{
		BaseDNByTenant: tenants,
		MemberChanged:  ldapWritebackQueue(tenants),
		NewWriteback: func(deps api.LDAPWritebackDeps) api.LDAPWritebackHandler {
			return newLDAPWriteback(deps, targets)
		},
	}, nil
}

// readLDAPCAFile loads auth.ldap.ca_file, when set, and checks at startup that
// it holds a CA certificate, before the first sign-in needs it.
func readLDAPCAFile(path, endpoint string) ([]byte, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(path) // #nosec G304 -- the operator-configured CA bundle path (CWE-22)
	if err != nil {
		return nil, fmt.Errorf("server: read auth.ldap.ca_file %q: %w", path, err)
	}
	host := "directory"
	if u, err := url.Parse(strings.TrimSpace(endpoint)); err == nil && u.Hostname() != "" {
		host = u.Hostname()
	}
	if _, err := mtls.DirectoryClientTLSConfigPinned(raw, host); err != nil {
		return nil, fmt.Errorf("server: auth.ldap.ca_file %q: %w", path, err)
	}
	return raw, nil
}
