// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/netsec"
)

// VaultRecoveryConfig names an operator-controlled receipt directory and
// pins the original caller at the selected audit device. It carries no token.
type VaultRecoveryConfig struct {
	Directory    string `json:"directory"`
	Device       string `json:"audit_device"`
	AccessorHMAC string `json:"signing_accessor_hmac"`
}

var vaultDeviceName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,127}$`)
var vaultAccessorDigest = regexp.MustCompile(`^hmac-sha256:[0-9a-f]{64}$`)

var vaultPathComponent = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,255}$`)

// ValidVaultSigningPath limits recovery to one PKI signing route. The
// worker also calls the privileged audit-hash API on the same origin.
func ValidVaultSigningPath(mount, role string) bool {
	parts := strings.Split(mount, "/")
	if len(mount) > 1024 || !vaultPathComponent.MatchString(role) {
		return false
	}
	switch parts[0] {
	case "sys", "auth", "cubbyhole", "identity":
		return false
	}
	for _, part := range parts {
		if !vaultPathComponent.MatchString(part) {
			return false
		}
	}
	return true
}

// ValidFor is shared by configuration validation and worker-side inspection.
func (v VaultRecoveryConfig) ValidFor(endpoint, mount, role string) bool {
	u, err := url.Parse(endpoint)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil &&
		(endpoint == "https://"+u.Host || endpoint == "https://"+u.Host+"/") &&
		ValidVaultSigningPath(mount, role) && filepath.IsAbs(v.Directory) && filepath.Clean(v.Directory) == v.Directory &&
		vaultDeviceName.MatchString(v.Device) && vaultAccessorDigest.MatchString(v.AccessorHMAC)
}

// ExternalCATypes is the closed set of upstream certificate-authority drivers
// compiled into the shipped control-plane binary. An integration is reachable
// only when an operator creates an external_cas entry for it.
var ExternalCATypes = []string{
	"adcs", "awspca", "azurekv", "digicert", "ejbca", "entrust",
	"gcpcas", "globalsign", "letsencrypt", "sectigo", "shellca",
	"smallstep", "vaultpki", "venafi",
}

// ExternalCAConfig is one operator-owned upstream CA binding. It contains only
// non-secret routing metadata and references to secret files. Credentials are
// loaded immediately before one outbox delivery and destroyed immediately after
// that delivery; they are never retained in the process-wide registry.
//
// Fields are intentionally shared by the small, closed provider set. Validation
// below rejects a binding that is incomplete for its selected Type. Keeping this
// as ordinary JSON (rather than an opaque provider blob) lets config validation
// fail closed before the HTTP server begins accepting requests.
type ExternalCAConfig struct {
	ID       string `json:"id"`
	Type     string `json:"type"`
	Name     string `json:"name,omitempty"`
	TenantID string `json:"tenant_id"`

	Endpoint string `json:"endpoint,omitempty"`

	// Network is operator policy, never tenant input. Private endpoints must be
	// constrained to exact CIDRs; plaintext HTTP needs a second explicit opt-in.
	Network ExternalCANetworkConfig `json:"network,omitempty"`

	// ADCS / Microsoft Certificate Enrollment Web Service.
	CAConfig string `json:"ca_config,omitempty"`
	Template string `json:"template,omitempty"`
	// RevocationRelay is the enrolled common name of the domain-joined network
	// relay that revokes this issuer's certificates with certutil (A162). It
	// The relay belongs to the same tenant as this authority.
	RevocationRelay string `json:"revocation_relay,omitempty"`

	// AWS Private CA.
	Region                  string `json:"region,omitempty"`
	CertificateAuthorityARN string `json:"certificate_authority_arn,omitempty"`
	SigningAlgorithm        string `json:"signing_algorithm,omitempty"`
	AccessKeyID             string `json:"access_key_id,omitempty"`
	SecretAccessKeyRef      string `json:"secret_access_key_ref,omitempty"`
	SessionTokenRef         string `json:"session_token_ref,omitempty"`

	// Azure Keys/Managed HSM CA custody / Google CAS. Azure binds an existing
	// non-exportable signing key to the matching operator CA certificate chain.
	KeyName       string `json:"key_name,omitempty"`
	KeyVersion    string `json:"key_version,omitempty"`
	ManagedKeyRef string `json:"managed_key_ref,omitempty"`
	CACertFile    string `json:"ca_cert_file,omitempty"`
	// Issuer-specific URLs that the native Azure CA places in the signed leaf.
	CRLDistributionPoints  []string `json:"crl_distribution_points,omitempty"`
	OCSPServers            []string `json:"ocsp_servers,omitempty"`
	IssuingCertificateURLs []string `json:"issuing_certificate_urls,omitempty"`
	CAPool                 string   `json:"ca_pool,omitempty"`
	BearerTokenRef         string   `json:"bearer_token_ref,omitempty"`

	// DigiCert / GlobalSign.
	APIKeyRef    string `json:"api_key_ref,omitempty"`
	APISecretRef string `json:"api_secret_ref,omitempty"`
	AtlasV2      bool   `json:"atlas_v2,omitempty"`
	Product      string `json:"product,omitempty"`

	// EJBCA.
	CAName             string `json:"ca_name,omitempty"`
	CertificateProfile string `json:"certificate_profile,omitempty"`
	EndEntityProfile   string `json:"end_entity_profile,omitempty"`
	Username           string `json:"username,omitempty"`
	PasswordRef        string `json:"password_ref,omitempty"`

	// AD CS domain-integrated authentication (A158): a Kerberos keytab answers
	// Web Enrollment's Negotiate challenge, so no password is configured. The
	// keytab reference is a file:/absolute/path credential reference.
	KerberosRealm     string   `json:"kerberos_realm,omitempty"`
	KerberosPrincipal string   `json:"kerberos_principal,omitempty"`
	KerberosKDCs      []string `json:"kerberos_kdcs,omitempty"`
	KerberosKeytabRef string   `json:"kerberos_keytab_ref,omitempty"`
	KerberosSPN       string   `json:"kerberos_spn,omitempty"`

	// Entrust.
	EntrustGatewayV1 bool   `json:"entrust_gateway_v1,omitempty"`
	CAID             string `json:"ca_id,omitempty"`
	ProfileID        string `json:"profile_id,omitempty"`

	// Let's Encrypt or another ACME directory.
	DirectoryURL string `json:"directory_url,omitempty"`

	// External Account Binding for the upstream ACME account (RFC 8555 §7.3.4,
	// A177). CAs such as CertiNext (InCommon) and HARICA (GÉANT TCS) admit an
	// account only when its registration carries a MAC over the account key
	// under a pre-issued key id. EABKeyID is public; EABHMACKeyRef is a
	// credential reference (file:/absolute/path), never the key itself, and the
	// key is held as locked, zeroed bytes while the driver lives. Both must be
	// set together: one without the other is a configuration error.
	EABKeyID      string `json:"eab_key_id,omitempty"`
	EABHMACKeyRef string `json:"eab_hmac_key_ref,omitempty"`

	// ACMEProfile is the draft-ietf-acme-profiles profile requested on every
	// order placed with this authority (A56). The client requests it only when
	// the authority's directory advertises it; otherwise issuance fails before
	// an order exists. Empty lets the authority apply its default.
	ACMEProfile string `json:"acme_profile,omitempty"`

	// UpstreamDNS01 enables unattended domain validation against this
	// authority: trstctl publishes the dns-01 challenge record itself, using
	// the DNS-01 provider configs that have set allow_upstream_dv (epic B7).
	//
	// Off by default. With it off this issuer can only obtain certificates for
	// identifiers the authority has already authorized out of band, which is
	// what shipped before and is still the correct posture for an operator who
	// has not decided to hand trstctl publish rights in their zones.
	UpstreamDNS01 bool `json:"upstream_dns01,omitempty"`

	// UpstreamDNSPersist answers dns-persist-01 (P1) when the authority
	// offers it: the standing record is published once through the same
	// provider configs and never retracted, so renewals need no DNS change.
	// Requires upstream_dns01; ACME authorities only. Off by default until a
	// public CA offers the challenge in production.
	UpstreamDNSPersist bool `json:"upstream_dns_persist,omitempty"`

	// UpstreamDNSPersistIssuer pins the issuer domain name the standing
	// record names (P1-L5), for an authority that lists several in its
	// dns-persist-01 challenge. Empty uses the first name the authority
	// lists. A pinned name the authority does not list refuses the order
	// instead of publishing a record for another name. A lowercase DNS name;
	// requires upstream_dns_persist.
	UpstreamDNSPersistIssuer string `json:"upstream_dns_persist_issuer,omitempty"`

	// ARIIssuerKeyIDs names this authority's issuing intermediates by their
	// Subject Key Identifier (hex), so a DISCOVERED leaf that carries one of
	// them as its Authority Key Identifier gets an upstream ARI poll too (A51).
	// A leaf trstctl obtained from this authority is bound to it by an
	// authenticated issuance fact and needs no entry here; this list is the
	// operator's declaration for leaves that arrived through discovery, whose
	// issuer trstctl can only read off the certificate. The poll is a public,
	// unauthenticated GET against this authority's fixed directory.
	ARIIssuerKeyIDs []string `json:"ari_issuer_key_ids,omitempty"`

	// CAAIssuerDomain is THIS authority's CAA identifier ("letsencrypt.org"),
	// not trstctl's. It is required whenever UpstreamDNS01 is on: the check
	// asks whether the domain's CAA policy authorizes the CA about to issue,
	// and against an empty issuer it would authorize everyone while looking
	// like a control.
	CAAIssuerDomain string `json:"caa_issuer_domain,omitempty"`

	// DCVTimeout bounds how long a DigiCert or Sectigo authority waits for
	// the vendor to validate its published DNS records (A165-L4): a Go
	// duration from 10s to 1h, 10m when unset. Checks start at the poll
	// interval and back off to 30 seconds apart.
	DCVTimeout string `json:"dcv_timeout,omitempty"`

	// Sectigo SCM.
	Login       string `json:"login,omitempty"`
	CustomerURI string `json:"customer_uri,omitempty"`
	OrgID       int    `json:"org_id,omitempty"`
	CertType    int    `json:"cert_type,omitempty"`

	// shellca. EnvRefs maps a logical credential name to a credential file
	// reference. The child receives only NAME_FD=<descriptor>; credential bytes
	// never enter its string environment.
	Command string            `json:"command,omitempty"`
	Args    []string          `json:"args,omitempty"`
	EnvRefs map[string]string `json:"env_refs,omitempty"`

	// Smallstep.
	ProvisionerName   string `json:"provisioner_name,omitempty"`
	ProvisionerKeyRef string `json:"provisioner_key_ref,omitempty"`
	// ProvisionerPasswordRef opens a provisioner key that is kept encrypted,
	// such as the encryptedKey that `step ca provisioner list` prints.
	ProvisionerPasswordRef string `json:"provisioner_password_ref,omitempty"`

	// Vault PKI.
	NotBeforeDuration string               `json:"not_before_duration,omitempty"`
	VaultRecovery     *VaultRecoveryConfig `json:"vault_recovery,omitempty"`
	Mount             string               `json:"mount,omitempty"`
	Role              string               `json:"role,omitempty"`
	DefaultTTL        string               `json:"default_ttl,omitempty"`

	// Venafi TPP / TLS Protect.
	AccessTokenRef string `json:"access_token_ref,omitempty"`
	PolicyDN       string `json:"policy_dn,omitempty"`
	Application    string `json:"application,omitempty"`
	// RevokeBy is how a revocation addresses the certificate at Venafi
	// (OD-7): thumbprint (the default) or certificate_dn, for a policy that
	// revokes only by the certificate object's DN.
	RevokeBy string `json:"revoke_by,omitempty"`

	PollInterval string `json:"poll_interval,omitempty"`
}

// ExternalCANetworkConfig is the outbound policy shared by all HTTP-backed CA
// integrations. RootCAFile pins a private trust root. ClientCertFile/KeyFile are
// an optional mTLS identity; both must be present together.
type ExternalCANetworkConfig struct {
	AllowPrivateEndpoint bool     `json:"allow_private_endpoint,omitempty"`
	PrivateEgressCIDRs   []string `json:"private_egress_cidrs,omitempty"`
	AllowInsecureHTTP    bool     `json:"allow_insecure_http,omitempty"`
	RootCAFile           string   `json:"root_ca_file,omitempty"`
	ClientCertFile       string   `json:"client_cert_file,omitempty"`
	ClientKeyFile        string   `json:"client_key_file,omitempty"`
	ServerName           string   `json:"server_name,omitempty"`
	Timeout              string   `json:"timeout,omitempty"`
}

// TimeoutDuration returns the complete per-provider HTTP deadline.
func (n ExternalCANetworkConfig) TimeoutDuration() (time.Duration, error) {
	if strings.TrimSpace(n.Timeout) == "" {
		return 15 * time.Second, nil
	}
	d, err := time.ParseDuration(n.Timeout)
	if err != nil || d <= 0 {
		return 0, errors.New("timeout must be a positive Go duration")
	}
	return d, nil
}

// PrivatePrefixes parses the already-validated private endpoint allowlist.
func (n ExternalCANetworkConfig) PrivatePrefixes() ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(n.PrivateEgressCIDRs))
	for _, raw := range normalizedExternalCAStrings(n.PrivateEgressCIDRs) {
		prefix, err := netsec.ParseEgressAllowPrefix(raw)
		if err != nil {
			return nil, fmt.Errorf("private_egress_cidrs contains invalid CIDR %q", raw)
		}
		out = append(out, prefix)
	}
	return out, nil
}

// UsesGlobalSignAtlas selects the native protocol on the public Atlas service.
// A private Atlas-compatible service can select it on its own origin.
func (c ExternalCAConfig) UsesGlobalSignAtlas() bool {
	if c.Type != "globalsign" {
		return false
	}
	u, err := url.Parse(c.Endpoint)
	return c.AtlasV2 || (err == nil && strings.HasSuffix(strings.TrimSuffix(strings.ToLower(u.Hostname()), "."), ".api.hvca.globalsign.com"))
}

// PollIntervalDuration returns zero when a provider should use its own default.
// DCVTimeoutDuration returns zero when the vendor's default validation
// budget applies (A165-L4).
func (c ExternalCAConfig) DCVTimeoutDuration() (time.Duration, error) {
	if strings.TrimSpace(c.DCVTimeout) == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(strings.TrimSpace(c.DCVTimeout))
	if err != nil || d < 10*time.Second || d > time.Hour {
		return 0, errors.New("dcv_timeout must be a Go duration from 10s to 1h")
	}
	return d, nil
}

// validateExternalCADCVTimeout checks dcv_timeout (A165-L4).
func validateExternalCADCVTimeout(where string, c ExternalCAConfig) error {
	if strings.TrimSpace(c.DCVTimeout) == "" {
		return nil
	}
	if (c.Type != "digicert" && c.Type != "sectigo") || !c.UpstreamDNS01 {
		return fmt.Errorf("%s.dcv_timeout applies only to digicert and sectigo authorities with upstream_dns01 enabled", where)
	}
	if _, err := c.DCVTimeoutDuration(); err != nil {
		return fmt.Errorf("%s.%w", where, err)
	}
	return nil
}

func (c ExternalCAConfig) PollIntervalDuration() (time.Duration, error) {
	if strings.TrimSpace(c.PollInterval) == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(c.PollInterval)
	if err != nil || d <= 0 {
		return 0, errors.New("poll_interval must be a positive Go duration")
	}
	return d, nil
}

// VaultBackdate mirrors the signing role. Vault starts validity before the
// current time but measures its TTL from the current time.
func (c ExternalCAConfig) VaultBackdate() (time.Duration, error) {
	if c.NotBeforeDuration == "" {
		return 30 * time.Second, nil
	}
	d, err := time.ParseDuration(c.NotBeforeDuration)
	if err != nil || d < 0 || d%time.Second != 0 {
		return 0, errors.New("not_before_duration must be a nonnegative whole number of seconds, for example 30s")
	}
	return d, nil
}

// DefaultTTLDuration returns zero when the adapter should use its own default.
func (c ExternalCAConfig) DefaultTTLDuration() (time.Duration, error) {
	if strings.TrimSpace(c.DefaultTTL) == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(c.DefaultTTL)
	if err != nil || d <= 0 {
		return 0, errors.New("default_ttl must be a positive Go duration")
	}
	return d, nil
}

// normalizeExternalCATypes canonicalizes each external CA's type once, as the
// configuration loads, so validation and the issuance factory read the same
// value: "LetsEncrypt" in a config file is the letsencrypt type, not a type
// validation accepts and issuance then refuses.
func (c *Config) normalizeExternalCATypes() {
	for i := range c.ExternalCAs {
		c.ExternalCAs[i].Type = strings.ToLower(strings.TrimSpace(c.ExternalCAs[i].Type))
	}
}

// ValidateExternalCAs is exported for config-focused tests and embedders.
// Config.Validate calls the package-local twin after Config grows ExternalCAs.
func ValidateExternalCAs(items []ExternalCAConfig) error {
	return errors.Join(validateExternalCAs(items)...)
}

func validateExternalCAs(items []ExternalCAConfig) []error {
	known := make(map[string]bool, len(ExternalCATypes))
	for _, typ := range ExternalCATypes {
		known[typ] = true
	}
	seen := map[string]bool{}
	var errs []error
	for i, item := range items {
		where := fmt.Sprintf("external_cas[%d]", i)
		item.ID = strings.TrimSpace(item.ID)
		if item.ID == "" {
			errs = append(errs, fmt.Errorf("%s.id is required", where))
		} else if seen[item.ID] {
			errs = append(errs, fmt.Errorf("%s.id %q is duplicated", where, item.ID))
		}
		seen[item.ID] = true
		if !known[item.Type] {
			errs = append(errs, fmt.Errorf("%s.type %q is not a built-in external CA", where, item.Type))
			continue
		}
		if strings.TrimSpace(item.Name) == "" {
			errs = append(errs, fmt.Errorf("%s.name is required", where))
		}
		if tenantID, err := uuid.Parse(strings.TrimSpace(item.TenantID)); err != nil || tenantID == uuid.Nil {
			errs = append(errs, fmt.Errorf("%s.tenant_id must name a non-zero tenant UUID", where))
		}
		errs = append(errs, validateExternalCANetwork(where, item)...)
		errs = append(errs, validateExternalCAProvider(where, item)...)
	}
	return errs
}

func validateExternalCANetwork(where string, item ExternalCAConfig) []error {
	var errs []error
	n := item.Network
	if _, err := n.TimeoutDuration(); err != nil {
		errs = append(errs, fmt.Errorf("%s.network.%w", where, err))
	}
	if _, err := item.PollIntervalDuration(); err != nil {
		errs = append(errs, fmt.Errorf("%s.%w", where, err))
	}
	if _, err := item.DefaultTTLDuration(); err != nil {
		errs = append(errs, fmt.Errorf("%s.%w", where, err))
	}
	if !n.AllowPrivateEndpoint && len(normalizedExternalCAStrings(n.PrivateEgressCIDRs)) != 0 {
		errs = append(errs, fmt.Errorf("%s.network.private_egress_cidrs requires allow_private_endpoint=true", where))
	}
	if n.AllowPrivateEndpoint && len(normalizedExternalCAStrings(n.PrivateEgressCIDRs)) == 0 {
		errs = append(errs, fmt.Errorf("%s.network.allow_private_endpoint requires private_egress_cidrs", where))
	}
	if _, err := n.PrivatePrefixes(); err != nil {
		errs = append(errs, fmt.Errorf("%s.network.%w", where, err))
	}
	for _, field := range []struct{ name, value string }{
		{"root_ca_file", n.RootCAFile}, {"client_cert_file", n.ClientCertFile}, {"client_key_file", n.ClientKeyFile},
	} {
		if field.value != "" && !filepath.IsAbs(strings.TrimSpace(field.value)) {
			errs = append(errs, fmt.Errorf("%s.network.%s must be an absolute path", where, field.name))
		}
	}
	if (n.ClientCertFile == "") != (n.ClientKeyFile == "") {
		errs = append(errs, fmt.Errorf("%s.network.client_cert_file and client_key_file must be set together", where))
	}
	if n.ClientCertFile != "" && n.RootCAFile == "" {
		errs = append(errs, fmt.Errorf("%s.network.root_ca_file is required with a client mTLS identity", where))
	}
	endpoint := externalCAEndpoint(item)
	if endpoint == "" && item.Type != "shellca" {
		errs = append(errs, fmt.Errorf("%s endpoint is required for %s", where, item.Type))
		return errs
	}
	if endpoint != "" {
		u, err := url.Parse(endpoint)
		if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
			errs = append(errs, fmt.Errorf("%s endpoint must be an absolute http(s) URL", where))
		} else if u.Scheme == "http" && (!n.AllowInsecureHTTP || !netsec.IsLoopbackHost(u.Hostname())) {
			errs = append(errs, fmt.Errorf("%s endpoint must use https; explicit insecure http is allowed only for loopback development/emulators", where))
		} else if n.AllowInsecureHTTP && (u.Scheme != "http" || !netsec.IsLoopbackHost(u.Hostname())) {
			errs = append(errs, fmt.Errorf("%s network.allow_insecure_http requires an HTTP loopback endpoint", where))
		}
		if n.AllowInsecureHTTP && (n.RootCAFile != "" || n.ClientCertFile != "" || n.ClientKeyFile != "" || n.ServerName != "") {
			errs = append(errs, fmt.Errorf("%s network.allow_insecure_http cannot be combined with TLS trust or client-identity fields", where))
		}
	}
	return errs
}

func validateExternalCAProvider(where string, c ExternalCAConfig) []error {
	var errs []error
	require := func(value, field string) {
		if strings.TrimSpace(value) == "" {
			errs = append(errs, fmt.Errorf("%s.%s is required for %s", where, field, c.Type))
		}
	}
	credential := func(value, field string, optional bool) {
		if strings.TrimSpace(value) == "" && optional {
			return
		}
		if err := validateExternalCACredentialRef(value); err != nil {
			errs = append(errs, fmt.Errorf("%s.%s: %w", where, field, err))
		}
	}
	switch c.Type {
	case "adcs":
		require(c.CAConfig, "ca_config")
		require(c.Template, "template")
		credential(c.PasswordRef, "password_ref", true)
		errs = append(errs, validateADCSKerberos(c, where)...)
		errs = append(errs, validateADCSRevocationRelay(c, where)...)
		if strings.TrimSpace(c.PasswordRef) != "" {
			endpoint, _ := url.Parse(strings.TrimSpace(c.Endpoint))
			if endpoint == nil || !strings.EqualFold(endpoint.Scheme, "https") {
				errs = append(errs, fmt.Errorf("%s.password_ref requires an https endpoint because AD CS Basic authentication exposes the password over plaintext HTTP", where))
			}
		}
	case "awspca":
		require(c.Region, "region")
		require(c.CertificateAuthorityARN, "certificate_authority_arn")
		require(c.AccessKeyID, "access_key_id")
		credential(c.SecretAccessKeyRef, "secret_access_key_ref", false)
		credential(c.SessionTokenRef, "session_token_ref", true)
	case "azurekv":
		if _, err := uuid.Parse(strings.TrimSpace(c.TenantID)); err != nil {
			errs = append(errs, fmt.Errorf("%s.tenant_id must be a UUID for azurekv", where))
		}
		managedRef, err := url.Parse(strings.TrimSpace(c.ManagedKeyRef))
		if err != nil || managedRef.Scheme != "https" || managedRef.Host == "" || managedRef.User != nil || managedRef.RawQuery != "" || managedRef.Fragment != "" || !strings.Contains(managedRef.EscapedPath(), "/keys/") {
			errs = append(errs, fmt.Errorf("%s.managed_key_ref must be the HTTPS key ref returned by the tenant's managed-key lifecycle", where))
		}
		if c.KeyName != "" || c.KeyVersion != "" || c.BearerTokenRef != "" {
			errs = append(errs, fmt.Errorf("%s azurekv credentials/key components belong in signer managed_keys; use managed_key_ref here", where))
		}
		if !filepath.IsAbs(strings.TrimSpace(c.CACertFile)) {
			errs = append(errs, fmt.Errorf("%s.ca_cert_file must be an absolute path for azurekv", where))
		}
	case "gcpcas":
		require(c.CAPool, "ca_pool")
		credential(c.BearerTokenRef, "bearer_token_ref", false)
	case "digicert":
		credential(c.APIKeyRef, "api_key_ref", false)
	case "ejbca":
		require(c.CAName, "ca_name")
		require(c.CertificateProfile, "certificate_profile")
		require(c.EndEntityProfile, "end_entity_profile")
		credential(c.BearerTokenRef, "bearer_token_ref", true)
		credential(c.PasswordRef, "password_ref", true)
		if c.BearerTokenRef == "" && c.Network.ClientCertFile == "" {
			errs = append(errs, fmt.Errorf("%s requires bearer_token_ref or a network mTLS identity", where))
		}
	case "entrust":
		require(c.CAID, "ca_id")
		if c.EntrustGatewayV1 {
			require(c.ProfileID, "profile_id")
			if !strings.HasPrefix(c.Endpoint, "https://") {
				errs = append(errs, fmt.Errorf("%s.endpoint requires HTTPS for Entrust CA Gateway v1", where))
			}
		}
		if c.Network.ClientCertFile == "" {
			errs = append(errs, fmt.Errorf("%s requires a network mTLS identity", where))
		}
	case "globalsign":
		credential(c.APIKeyRef, "api_key_ref", false)
		credential(c.APISecretRef, "api_secret_ref", false)
		if c.UsesGlobalSignAtlas() && (c.Network.ClientCertFile == "" || c.Network.ClientKeyFile == "" || !strings.HasPrefix(c.Endpoint, "https://")) {
			errs = append(errs, fmt.Errorf("%s requires HTTPS and a network mTLS identity for GlobalSign Atlas v2", where))
		}
	case "letsencrypt":
		// The ACME account key is generated and held by the isolated signer.
		keyID, keyRef := strings.TrimSpace(c.EABKeyID), strings.TrimSpace(c.EABHMACKeyRef)
		if (keyID == "") != (keyRef == "") {
			errs = append(errs, fmt.Errorf(
				"%s.eab_key_id and eab_hmac_key_ref must be set together: external account binding needs both the key id and the MAC key reference", where))
		}
		credential(c.EABHMACKeyRef, "eab_hmac_key_ref", true)
		for i, keyID := range c.ARIIssuerKeyIDs {
			if _, err := NormalizeARIIssuerKeyID(keyID); err != nil {
				errs = append(errs, fmt.Errorf("%s.ari_issuer_key_ids[%d]: %w", where, i, err))
			}
		}
	case "sectigo":
		require(c.Login, "login")
		credential(c.PasswordRef, "password_ref", false)
		require(c.CustomerURI, "customer_uri")
		if c.OrgID <= 0 || c.CertType <= 0 {
			errs = append(errs, fmt.Errorf("%s.org_id and cert_type must be positive for sectigo", where))
		}
	case "shellca":
		if !filepath.IsAbs(strings.TrimSpace(c.Command)) {
			errs = append(errs, fmt.Errorf("%s.command must be an absolute path for shellca", where))
		}
		for name, ref := range c.EnvRefs {
			if strings.TrimSpace(name) == "" || strings.Contains(name, "=") {
				errs = append(errs, fmt.Errorf("%s.env_refs contains invalid environment name %q", where, name))
			}
			credential(ref, "env_refs["+name+"]", false)
		}
	case "smallstep":
		require(c.ProvisionerName, "provisioner_name")
		credential(c.ProvisionerKeyRef, "provisioner_key_ref", false)
		credential(c.ProvisionerPasswordRef, "provisioner_password_ref", true)
	case "vaultpki":
		require(c.Mount, "mount")
		require(c.Role, "role")
		credential(c.BearerTokenRef, "bearer_token_ref", false)
	case "venafi":
		credential(c.AccessTokenRef, "access_token_ref", false)
		require(c.PolicyDN, "policy_dn")
	}
	return append(errs, validateExternalCAFieldScope(where, c)...)
}

// validateExternalCAFieldScope checks the fields that only some authority
// types can use. Upstream DV is served for ACME and, since A165, DigiCert and
// Sectigo (their DNS TXT domain validation); setting it elsewhere is rejected
// rather than ignored. An operator who writes upstream_dns01 on an authority
// that cannot use it has stated an intent the platform cannot carry out;
// accepting the file and dropping the field would leave them believing
// validation is automated right up until the reuse window closes.
func validateExternalCAFieldScope(where string, c ExternalCAConfig) []error {
	var errs []error
	if c.NotBeforeDuration != "" {
		if c.Type != "vaultpki" {
			errs = append(errs, fmt.Errorf("%s.not_before_duration requires vaultpki", where))
		} else if _, err := c.VaultBackdate(); err != nil {
			errs = append(errs, fmt.Errorf("%s.%w", where, err))
		}
	}
	if v := c.VaultRecovery; v != nil {
		if c.Type != "vaultpki" || c.Network.AllowInsecureHTTP || !v.ValidFor(c.Endpoint, c.Mount, c.Role) {
			errs = append(errs, fmt.Errorf("%s.vault_recovery requires a Vault HTTPS origin, a PKI mount and role without path escapes, an absolute clean directory, a single audit device name and a signing accessor HMAC", where))
		}
	}
	if c.EntrustGatewayV1 && c.Type != "entrust" {
		errs = append(errs, fmt.Errorf("%s.entrust_gateway_v1 requires an entrust authority", where))
	}
	for _, field := range []struct {
		name string
		urls []string
	}{
		{"crl_distribution_points", c.CRLDistributionPoints}, {"ocsp_servers", c.OCSPServers}, {"issuing_certificate_urls", c.IssuingCertificateURLs},
	} {
		if len(field.urls) != 0 && c.Type != "azurekv" {
			errs = append(errs, fmt.Errorf("%s.%s applies only to the native azurekv issuer", where, field.name))
			continue
		}
		for _, raw := range field.urls {
			u, err := url.Parse(raw)
			if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.Fragment != "" || u.RawQuery != "" {
				errs = append(errs, fmt.Errorf("%s.%s requires an HTTP or HTTPS certificate distribution URL without credentials, query, or fragment", where, field.name))
			}
		}
	}

	if UpstreamDNS01Capable(c.Type) && c.UpstreamDNS01 && strings.TrimSpace(c.CAAIssuerDomain) == "" {
		errs = append(errs, fmt.Errorf(
			"%s.caa_issuer_domain is required when upstream_dns01 is enabled: the CAA check "+
				"must name the authority that will issue, and an empty issuer authorizes every CA", where))
	}
	if err := validateExternalCADCVTimeout(where, c); err != nil {
		errs = append(errs, err)
	}
	if c.UpstreamDNSPersist && (c.Type != "letsencrypt" || !c.UpstreamDNS01) {
		errs = append(errs, fmt.Errorf("%s.upstream_dns_persist applies only to ACME (letsencrypt) authorities with upstream_dns01 enabled", where))
	}
	if pin := c.UpstreamDNSPersistIssuer; pin != "" {
		switch {
		case !c.UpstreamDNSPersist:
			errs = append(errs, fmt.Errorf("%s.upstream_dns_persist_issuer needs upstream_dns_persist", where))
		case len(pin) > 253 || !issuerDomainNamePattern.MatchString(pin):
			// The name is written into the TXT record's value: anything but a
			// DNS name could add a parameter to the record.
			errs = append(errs, fmt.Errorf("%s.upstream_dns_persist_issuer %q is not a lowercase DNS name", where, pin))
		}
	}
	if c.Type != "letsencrypt" && strings.TrimSpace(c.ACMEProfile) != "" {
		errs = append(errs, fmt.Errorf("%s.acme_profile applies only to ACME (letsencrypt) authorities, not %q", where, c.Type))
	}
	if c.Type != "letsencrypt" && len(c.ARIIssuerKeyIDs) > 0 {
		errs = append(errs, fmt.Errorf("%s.ari_issuer_key_ids applies only to ACME (letsencrypt) authorities, not %q", where, c.Type))
	}
	if c.Type != "letsencrypt" && (strings.TrimSpace(c.EABKeyID) != "" || strings.TrimSpace(c.EABHMACKeyRef) != "") {
		errs = append(errs, fmt.Errorf("%s.eab_key_id/eab_hmac_key_ref apply only to ACME (letsencrypt) authorities, not %q", where, c.Type))
	}
	if !UpstreamDNS01Capable(c.Type) && (c.UpstreamDNS01 || strings.TrimSpace(c.CAAIssuerDomain) != "") {
		errs = append(errs, fmt.Errorf(
			"%s.upstream_dns01/caa_issuer_domain apply only to ACME (letsencrypt), digicert and sectigo authorities, not %q",
			where, c.Type))
	}
	if c.Type != "adcs" && c.RevocationRelay != "" {
		errs = append(errs, fmt.Errorf("%s.revocation_relay applies only to adcs authorities, not %q", where, c.Type))
	}
	switch {
	case c.RevokeBy == "":
	case c.Type != "venafi":
		errs = append(errs, fmt.Errorf("%s.revoke_by applies only to venafi authorities, not %q", where, c.Type))
	case c.RevokeBy != "thumbprint" && c.RevokeBy != "certificate_dn":
		errs = append(errs, fmt.Errorf("%s.revoke_by %q must be thumbprint or certificate_dn", where, c.RevokeBy))
	}
	return errs
}

func externalCAEndpoint(c ExternalCAConfig) string {
	if c.Type == "letsencrypt" && strings.TrimSpace(c.DirectoryURL) != "" {
		return strings.TrimSpace(c.DirectoryURL)
	}
	return strings.TrimSpace(c.Endpoint)
}

// validateADCSRevocationRelay checks an AD CS relay revocation (A162).
func validateADCSRevocationRelay(c ExternalCAConfig, where string) []error {
	name := c.RevocationRelay
	if name == "" {
		return nil
	}
	var errs []error
	if _, err := uuid.Parse(strings.TrimSpace(c.TenantID)); err != nil {
		errs = append(errs, fmt.Errorf("%s.revocation_relay requires tenant_id: the relay is one tenant's enrolled agent", where))
	}
	if strings.TrimSpace(name) != name || len(name) > 128 || strings.ContainsAny(name, "/\\%?#") || strings.IndexFunc(name, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
		errs = append(errs, fmt.Errorf("%s.revocation_relay must be the relay agent's enrolled common name", where))
	}
	if strings.ContainsAny(c.CAConfig, `"`) || !strings.Contains(c.CAConfig, `\`) {
		errs = append(errs, fmt.Errorf("%s.revocation_relay needs ca_config as certsrv's HOST\\CA-Name identifier", where))
	}
	return errs
}

// validateADCSKerberos checks an AD CS Kerberos configuration (A158).
// Kerberos replaces Basic entirely; configuring both would leave a password to
// fall back to.
func validateADCSKerberos(c ExternalCAConfig, where string) []error {
	if strings.TrimSpace(c.KerberosKeytabRef) == "" {
		// Without a keytab the CA authenticates with Basic, so a Kerberos
		// setting here would be ignored without a word.
		var errs []error
		for _, field := range []struct {
			name string
			set  bool
		}{
			{"kerberos_realm", strings.TrimSpace(c.KerberosRealm) != ""},
			{"kerberos_principal", strings.TrimSpace(c.KerberosPrincipal) != ""},
			{"kerberos_kdcs", len(c.KerberosKDCs) > 0},
			{"kerberos_spn", strings.TrimSpace(c.KerberosSPN) != ""},
		} {
			if field.set {
				errs = append(errs, fmt.Errorf("%s.%s is set without kerberos_keytab_ref; Kerberos takes effect only with a keytab", where, field.name))
			}
		}
		return errs
	}
	var errs []error
	if strings.TrimSpace(c.PasswordRef) != "" {
		errs = append(errs, fmt.Errorf("%s: kerberos_keytab_ref and password_ref are mutually exclusive; Kerberos replaces Basic authentication", where))
	}
	if strings.TrimSpace(c.KerberosRealm) == "" {
		errs = append(errs, fmt.Errorf("%s.kerberos_realm is required", where))
	}
	if strings.TrimSpace(c.KerberosPrincipal) == "" {
		errs = append(errs, fmt.Errorf("%s.kerberos_principal is required", where))
	}
	if len(c.KerberosKDCs) == 0 {
		errs = append(errs, fmt.Errorf("%s.kerberos_kdcs must name at least one KDC host:port", where))
	}
	if err := validateExternalCACredentialRef(c.KerberosKeytabRef); err != nil {
		errs = append(errs, fmt.Errorf("%s.kerberos_keytab_ref: %w", where, err))
	}
	return errs
}

func validateExternalCACredentialRef(raw string) error {
	path, ok := strings.CutPrefix(strings.TrimSpace(raw), "file:")
	if !ok || !filepath.IsAbs(strings.TrimSpace(path)) {
		return errors.New("must use file:/absolute/path")
	}
	return nil
}

func normalizedExternalCAStrings(values []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value != "" && !seen[value] {
			seen[value] = true
			out = append(out, value)
		}
	}
	sort.Strings(out)
	return out
}

// NormalizeARIIssuerKeyID canonicalizes one ari_issuer_key_ids entry: hex of a
// Subject Key Identifier, case-insensitive, with optional colon separators,
// between 8 and 64 bytes (RFC 5280 SKIs are 20 bytes; HSM-derived ones vary).
func NormalizeARIIssuerKeyID(raw string) (string, error) {
	cleaned := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(raw), ":", ""))
	if cleaned == "" {
		return "", fmt.Errorf("issuer key id is empty")
	}
	if len(cleaned)%2 != 0 || len(cleaned) < 16 || len(cleaned) > 128 {
		return "", fmt.Errorf("issuer key id must be 8 to 64 bytes of hex")
	}
	for _, r := range cleaned {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return "", fmt.Errorf("issuer key id must be hex")
		}
	}
	return cleaned, nil
}

// UpstreamDNS01Capable reports whether trstctl can complete an authority
// kind's domain validation through the tenant's DNS-01 provider configs:
// ACME's dns-01 challenge, and DigiCert's and Sectigo's DNS TXT validation
// (A165).
func UpstreamDNS01Capable(kind string) bool {
	switch kind {
	case "letsencrypt", "digicert", "sectigo":
		return true
	default:
		return false
	}
}
