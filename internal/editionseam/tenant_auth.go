// SPDX-License-Identifier: BUSL-1.1

package editionseam

import (
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/auth"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/store"
)

// TenantAuthFactory is attached once by the commercial composition root. OIDC,
// session persistence and HTTP authentication hooks remain core-owned.
type TenantAuthFactory func(TenantAuthDeps) (TenantAuthConfig, error)
type TenantAuthDeps struct {
	Store            *store.Store
	SAML             config.SAML
	LDAP             config.LDAP
	Kerberos         config.Kerberos
	NTLM             config.NTLM
	SCIM             config.SCIM
	Secure           bool
	NewSessionIssuer func([]byte, time.Duration) *auth.SessionIssuer
	// SAMLEncryptionCertDER and SAMLEncryptionKeyPKCS8 are the service
	// provider's assertion-encryption identity (A77), loaded by the core from
	// auth.saml.sp_key_file; nil when none is configured. The factory copies
	// what it keeps; the core wipes these after the call.
	SAMLEncryptionCertDER  []byte
	SAMLEncryptionKeyPKCS8 []byte
}
type TenantAuthConfig struct {
	// Ways are the added sign-in ways, in the order their settings win when
	// several share a session: SAML, LDAP, Kerberos, NTLM.
	Ways []api.SignInWay
	SCIM *api.SCIMConfig
	// LDAPWriteback attaches LDAP directory writeback (A83); nil when off.
	LDAPWriteback *api.LDAPWritebackConfig
}
