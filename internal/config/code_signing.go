// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/githubidentity"
	"trstctl.com/trstctl/internal/netsec"
)

const defaultCodeSigningHTTPTimeout = 10 * time.Second

// CodeSigning configures the shipped F50 service. Every named key and keyless
// trust source is tenant-bound at composition time; the isolated signer owns all
// private key operations.
type CodeSigning struct {
	Enabled            bool                    `json:"enabled,omitempty"`
	Keys               []CodeSigningKey        `json:"keys,omitempty"`
	GitHubOIDCTenants  []CodeSigningGitHubOIDC `json:"github_oidc_tenants,omitempty"`
	EphemeralAlgorithm string                  `json:"ephemeral_algorithm,omitempty"`
	Rekor              CodeSigningRekor        `json:"rekor,omitempty"`
	// Transparency is "required" (also when empty): every signature is published
	// to the Rekor log below. "off" is for installations that have no log; each
	// signature is then recorded as not logged. Regulated governance refuses it.
	Transparency string `json:"transparency,omitempty"`
}

// The values of code_signing.transparency.
const (
	CodeSigningTransparencyRequired = "required"
	CodeSigningTransparencyOff      = "off"
)

// TransparencyOff reports that signatures are not published to any log.
func (c CodeSigning) TransparencyOff() bool {
	return strings.TrimSpace(c.Transparency) == CodeSigningTransparencyOff
}

// CodeSigningKey binds one user-facing key id to one signer-local handle under
// exactly one tenant. CreateIfMissing provisions a purpose-constrained key inside
// trstctl-signer; it never exports private material to the control plane.
type CodeSigningKey struct {
	TenantID           string `json:"tenant_id"`
	ID                 string `json:"id"`
	Handle             string `json:"handle,omitempty"`
	Algorithm          string `json:"algorithm,omitempty"`
	CreateIfMissing    bool   `json:"create_if_missing,omitempty"`
	RequireDualControl bool   `json:"require_dual_control,omitempty"`
	// CertificateChainFile is the PEM chain (leaf first) that names this key
	// for stock signing tools (P9): its leaf must carry the key's public key
	// and the codeSigning extended key usage, which startup checks.
	CertificateChainFile string `json:"certificate_chain_file,omitempty"`
	// AllowedIssuerSHA256 pins the CAs a chain attached through the API may
	// come from (C0374): SHA-256 fingerprints (hex) of issuing CA certificates.
	// With a list set, an attached chain must hold one of them above its leaf.
	// Empty allows any issuer.
	AllowedIssuerSHA256 []string `json:"allowed_issuer_sha256,omitempty"`
	// ManagedKeyProvider and ManagedKeyID name a key held in an HSM or cloud
	// KMS — an Enterprise managed key, created through the managed-keys API —
	// to sign with instead of a signer handle (P9). Startup checks the key is
	// active and of Algorithm; it cannot be combined with Handle,
	// CreateIfMissing or RequireDualControl.
	ManagedKeyProvider string `json:"managed_key_provider,omitempty"`
	ManagedKeyID       string `json:"managed_key_id,omitempty"`
}

// CodeSigningGitHubOIDC is one tenant's offline GitHub Actions OIDC trust source.
// JWKS is file/inline public material, so token verification does not fetch keys on
// the signing request hot path.
type CodeSigningGitHubOIDC struct {
	TenantID             string                `json:"tenant_id"`
	Issuer               string                `json:"issuer,omitempty"`
	Audience             string                `json:"audience"`
	JWKSFile             string                `json:"jwks_file,omitempty"`
	JWKSJSON             string                `json:"jwks_json,omitempty"`
	AllowedOwners        []string              `json:"allowed_owners,omitempty"`
	AllowedOwnerIDs      githubidentity.PinIDs `json:"allowed_owner_ids,omitempty"`
	AllowedRepositoryIDs githubidentity.PinIDs `json:"allowed_repository_ids,omitempty"`
}

// CodeSigningRekor configures asynchronous Rekor v1 HashedRekord publication.
// Endpoint defaults to Sigstore's public service but may name an operator-run
// Rekor instance. Private ranges require exact CIDR allowlisting.
type CodeSigningRekor struct {
	Endpoint          string   `json:"endpoint,omitempty"`
	Timeout           string   `json:"timeout,omitempty"`
	LogPublicKeyFile  string   `json:"log_public_key_file"`
	AllowPrivateCIDRs []string `json:"allow_private_cidrs,omitempty"`
	AllowInsecureHTTP bool     `json:"allow_insecure_http,omitempty"`
}

func (c CodeSigningRekor) TimeoutDuration() (time.Duration, error) {
	if strings.TrimSpace(c.Timeout) == "" {
		return defaultCodeSigningHTTPTimeout, nil
	}
	return time.ParseDuration(c.Timeout)
}

// applyCodeSigningEnv overlays scalar deployment switches. Tenant key and trust
// lists remain structured-config-only because flattening them into parallel env
// variables would make tenant/key associations ambiguous.
func applyCodeSigningEnv(getenv func(string) string, c *CodeSigning) {
	if c == nil {
		return
	}
	setBool(getenv, "TRSTCTL_CODE_SIGNING_ENABLED", &c.Enabled)
	setString(getenv, "TRSTCTL_CODE_SIGNING_TRANSPARENCY", &c.Transparency)
	setString(getenv, "TRSTCTL_CODE_SIGNING_EPHEMERAL_ALGORITHM", &c.EphemeralAlgorithm)
	setString(getenv, "TRSTCTL_CODE_SIGNING_REKOR_ENDPOINT", &c.Rekor.Endpoint)
	setString(getenv, "TRSTCTL_CODE_SIGNING_REKOR_TIMEOUT", &c.Rekor.Timeout)
	setString(getenv, "TRSTCTL_CODE_SIGNING_REKOR_LOG_PUBLIC_KEY_FILE", &c.Rekor.LogPublicKeyFile)
	setCSV(getenv, "TRSTCTL_CODE_SIGNING_REKOR_ALLOW_PRIVATE_CIDRS", &c.Rekor.AllowPrivateCIDRs)
	setBool(getenv, "TRSTCTL_CODE_SIGNING_REKOR_ALLOW_INSECURE_HTTP", &c.Rekor.AllowInsecureHTTP)
}

func validateCodeSigning(c CodeSigning) []error {
	if !c.Enabled {
		return nil
	}
	var errs []error
	if len(c.Keys) == 0 && len(c.GitHubOIDCTenants) == 0 {
		errs = append(errs, errors.New("code_signing requires at least one tenant key or GitHub OIDC trust source when enabled"))
	}
	seenIDs := map[string]bool{}
	seenHandles := map[string]bool{}
	for i, key := range c.Keys {
		where := fmt.Sprintf("code_signing.keys[%d]", i)
		if strings.TrimSpace(key.TenantID) == "" {
			errs = append(errs, fmt.Errorf("%s.tenant_id is required", where))
		}
		if strings.TrimSpace(key.ID) == "" {
			errs = append(errs, fmt.Errorf("%s.id is required", where))
		}
		identity := strings.TrimSpace(key.TenantID) + "\x00" + strings.TrimSpace(key.ID)
		if seenIDs[identity] {
			errs = append(errs, fmt.Errorf("%s duplicates tenant/key id", where))
		}
		seenIDs[identity] = true
		if handle := strings.TrimSpace(key.Handle); handle != "" {
			if seenHandles[handle] {
				errs = append(errs, fmt.Errorf("%s.handle %q is shared by multiple tenant keys", where, handle))
			}
			seenHandles[handle] = true
		}
		switch strings.ToLower(strings.TrimSpace(key.Algorithm)) {
		case "", "ecdsa-p256", "rsa-2048", "rsa-3072", "rsa-4096":
		default:
			errs = append(errs, fmt.Errorf("%s.algorithm %q is invalid for SHA-256 code signing", where, key.Algorithm))
		}
	}
	seenTenants := map[string]bool{}
	for i, source := range c.GitHubOIDCTenants {
		where := fmt.Sprintf("code_signing.github_oidc_tenants[%d]", i)
		tenant := strings.TrimSpace(source.TenantID)
		if tenant == "" {
			errs = append(errs, fmt.Errorf("%s.tenant_id is required", where))
		} else if seenTenants[tenant] {
			errs = append(errs, fmt.Errorf("%s duplicates tenant %q", where, tenant))
		}
		seenTenants[tenant] = true
		if strings.TrimSpace(source.Audience) == "" {
			errs = append(errs, fmt.Errorf("%s.audience is required", where))
		}
		if (strings.TrimSpace(source.JWKSFile) == "") == (strings.TrimSpace(source.JWKSJSON) == "") {
			errs = append(errs, fmt.Errorf("%s requires exactly one of jwks_file or jwks_json", where))
		}
		if _, err := githubidentity.NormalizeIDs(source.AllowedOwnerIDs); err != nil {
			errs = append(errs, fmt.Errorf("%s.allowed_owner_ids: %w", where, err))
		}
		if _, err := githubidentity.NormalizeIDs(source.AllowedRepositoryIDs); err != nil {
			errs = append(errs, fmt.Errorf("%s.allowed_repository_ids: %w", where, err))
		}
	}
	switch strings.TrimSpace(c.EphemeralAlgorithm) {
	case "", "ecdsa-p256":
	default:
		errs = append(errs, fmt.Errorf("code_signing.ephemeral_algorithm %q is invalid (keyless supports ecdsa-p256)", c.EphemeralAlgorithm))
	}
	switch strings.TrimSpace(c.Transparency) {
	case "", CodeSigningTransparencyRequired:
		errs = append(errs, validateCodeSigningRekor(c.Rekor)...)
	case CodeSigningTransparencyOff:
		if strings.TrimSpace(c.Rekor.Endpoint) != "" || strings.TrimSpace(c.Rekor.LogPublicKeyFile) != "" {
			errs = append(errs, errors.New("code_signing.transparency is off, so remove code_signing.rekor.endpoint and "+
				"code_signing.rekor.log_public_key_file, or set code_signing.transparency to required to use that log"))
		}
	default:
		errs = append(errs, fmt.Errorf("code_signing.transparency %q must be required or off", c.Transparency))
	}
	return errs
}

func validateCodeSigningRekor(c CodeSigningRekor) []error {
	var errs []error
	if strings.TrimSpace(c.LogPublicKeyFile) == "" {
		errs = append(errs, errors.New("code_signing.rekor.log_public_key_file is required to verify signed entry timestamps; "+
			"without any transparency log, set code_signing.transparency to off"))
	}
	timeout, err := c.TimeoutDuration()
	if err != nil {
		errs = append(errs, fmt.Errorf("code_signing.rekor.timeout %q is invalid: %w", c.Timeout, err))
	} else if timeout <= 0 {
		errs = append(errs, errors.New("code_signing.rekor.timeout must be positive"))
	}
	for _, raw := range c.AllowPrivateCIDRs {
		if _, err := netsec.ParseEgressAllowPrefix(raw); err != nil {
			errs = append(errs, fmt.Errorf("code_signing.rekor.allow_private_cidrs entry %q is invalid: %w", raw, err))
		}
	}
	if strings.TrimSpace(c.Endpoint) == "" {
		return errs
	}
	u, err := url.Parse(c.Endpoint)
	if err != nil || u.Host == "" {
		return append(errs, fmt.Errorf("code_signing.rekor.endpoint %q must be an absolute URL", c.Endpoint))
	}
	if u.Scheme == "https" {
		return errs
	}
	ip := net.ParseIP(u.Hostname())
	loopback := strings.EqualFold(u.Hostname(), "localhost") || (ip != nil && ip.IsLoopback())
	if u.Scheme != "http" || !c.AllowInsecureHTTP || !loopback {
		errs = append(errs, errors.New("code_signing.rekor.endpoint must use https; explicit insecure http is allowed only for loopback development/emulators"))
	}
	return errs
}
