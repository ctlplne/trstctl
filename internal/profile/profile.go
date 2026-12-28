// SPDX-License-Identifier: BUSL-1.1

// Package profile is trstctl's certificate-profile model (S8.1, F53): the
// versioned, fine-grained rules that govern what a certificate may be — allowed
// key types/sizes, EKUs, name constraints, validity ceilings, and which enrollment
// protocols may use the profile. Every issuance path validates a request against
// its bound profile BEFORE anything is signed.
//
// This package is deliberately free of crypto/x509 (AN-3): callers inspect a CSR
// through internal/crypto (CSRInfo) and pass the backend-agnostic attributes here.
package profile

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/lifetime"
)

// ErrApprovalRequired means an enrollment attempted to use an approval-gated
// profile without a decision bound to this exact certificate request.
var ErrApprovalRequired = errors.New("profile: issuance requires an exact approval intent")

// ACMEAuthMode selects how an ACME profile proves identifier control.
type ACMEAuthMode string

const (
	// ACMEAuthModePublicTrust keeps full ACME DV challenge validation. It is the
	// fail-closed default for trstctl because a missing profile knob must not turn
	// a public CA endpoint into an internal trust endpoint.
	ACMEAuthModePublicTrust ACMEAuthMode = "public_trust"
	// ACMEAuthModeTrustAuthenticated lets an already authenticated internal ACME
	// account move directly to a ready order. It is only for internal PKI profiles.
	ACMEAuthModeTrustAuthenticated ACMEAuthMode = "trust_authenticated"
)

// CertificateProfile is one immutable, versioned profile. A new edit is a new
// Version; prior versions remain resolvable (S8.1 acceptance).
type CertificateProfile struct {
	Name    string `json:"name"`
	Version int    `json:"version"`

	RequiresApproval      bool                        `json:"requires_approval,omitempty"`       // dual control for profile changes, issuance and operator revocation
	ApprovalCovers        string                      `json:"approval_covers,omitempty"`         // names, or rule; empty on an older rule means rule
	ApprovalExceptions    []ApprovalException         `json:"approval_exceptions,omitempty"`     // who may have which protected names alone
	AllowedKeyAlgorithms  []string                    `json:"allowed_key_algorithms"`            // e.g. ["ECDSA","RSA"]; empty = any
	MinRSABits            int                         `json:"min_rsa_bits"`                      // floor for RSA keys; 0 = DefaultMinRSABits
	MinECDSABits          int                         `json:"min_ecdsa_bits"`                    // floor for ECDSA curve size
	AllowedEKUs           []string                    `json:"allowed_ekus"`                      // e.g. ["serverAuth","clientAuth"]; empty = DefaultEKUs; never ocspSigning or any
	MaxValidity           Duration                    `json:"max_validity"`                      // full signed validity ceiling, including backdating; 0 = no ceiling
	DefaultValidity       Duration                    `json:"default_validity,omitempty"`        // lifetime of a certificate when the request names none; 0 = 30 days, or max_validity when that is shorter
	AllowedProtocols      []string                    `json:"allowed_protocols"`                 // enrollment protocols permitted; empty = any
	AllowWildcards        bool                        `json:"allow_wildcards,omitempty"`         // ACME only. DNS proof remains mandatory.
	ACMEAuthMode          ACMEAuthMode                `json:"acme_auth_mode,omitempty"`          // public_trust (default) or trust_authenticated
	AllowedDNSSuffixes    []string                    `json:"allowed_dns_suffixes"`              // name constraint; empty = unconstrained
	AllowedIPCIDRs        []string                    `json:"allowed_ip_cidrs"`                  // IP SAN ranges; set to permit IP SANs under a SAN policy
	AllowedEmailDomains   []string                    `json:"allowed_email_domains"`             // rfc822Name domains; set to permit email SANs under a SAN policy
	AllowedURIPrefixes    []string                    `json:"allowed_uri_prefixes"`              // URI authority and whole-path-segment prefixes; set to permit URI SANs under a SAN policy
	AllowedSubjectNames   []string                    `json:"allowed_subject_names,omitempty"`   // code-signing profiles only: the publisher names a request's common name may take
	ACMEDeviceAttestation ACMEDeviceAttestationPolicy `json:"acme_device_attestation,omitempty"` // explicit, default-off device-attest-01 policy
	// HostKeyAttestation makes a host-generated renewal under this profile
	// keep its key in the host's TPM and prove it (TPM-O1).
	HostKeyAttestation HostKeyAttestationPolicy `json:"host_key_attestation,omitempty"`
	// PublicTLS says the profile issues publicly trusted TLS server
	// certificates, which the CA/Browser Forum's dated maximum validity binds.
	// trstctl's own CA is never publicly trusted, so this is the operator's
	// statement about the CA behind the profile; the validity-readiness report
	// flags such a profile whose max_validity exceeds a step's maximum.
	PublicTLS bool `json:"public_tls,omitempty"`

	// UpstreamExternalCA routes protocol issuance under this profile (ACME,
	// EST, SCEP, CMP) to a configured external CA, by its registry ID, instead
	// of trstctl's own signer (A159): a standard protocol in front of an AD CS
	// template, one template per external CA entry. The profile's checks still
	// run first, and the upstream signs the client's CSR.
	UpstreamExternalCA string `json:"upstream_external_ca,omitempty"`
	// ManagedCAID binds explicitly selected enrollment profiles to one
	// signer-backed authority in the tenant's private hierarchy.
	ManagedCAID string `json:"managed_ca_id,omitempty"`
	// DefaultOwnerID is the team that answers for the certificates this profile issues to
	// clients that enroll by themselves. It applies when nothing else names an owner.
	DefaultOwnerID string `json:"default_owner_id,omitempty"`
	// EndsAt is when the rule stops: from then on it issues nothing. Empty means it stands
	// until somebody changes it. An exception that allows one weak key for a while sets it.
	EndsAt *time.Time `json:"ends_at,omitempty"`
}

// EndedAt reports whether the rule has ended at the given time.
func (p CertificateProfile) EndedAt(now time.Time) bool {
	return p.EndsAt != nil && !now.Before(*p.EndsAt)
}

// EndsWithin reports whether the rule ends in the window that starts now, and has not ended.
func (p CertificateProfile) EndsWithin(now time.Time, window time.Duration) bool {
	return p.EndsAt != nil && !p.EndedAt(now) && p.EndsAt.Sub(now) <= window
}

// DefaultEKUs are the extended key usages a profile that lists none allows:
// TLS server and client authentication. Before CR-052 such a profile allowed
// any usage the CSR asked for.
func DefaultEKUs() []string { return []string{"serverAuth", "clientAuth"} }

// EffectiveEKUs is the profile's extended key usage allow-list: AllowedEKUs, or
// DefaultEKUs when it lists none.
func (p CertificateProfile) EffectiveEKUs() []string {
	if len(p.AllowedEKUs) > 0 {
		return slices.Clone(p.AllowedEKUs)
	}
	return DefaultEKUs()
}

// AllowsServerAuth reports whether the profile permits the serverAuth extended
// key usage; an empty allow-list permits the default pair, which includes it.
func (p CertificateProfile) AllowsServerAuth() bool {
	return contains(p.EffectiveEKUs(), "serverAuth")
}

const maxAllowedSubjectNames = 50

// codeSigningOnly reports a profile that issues code-signing certificates and
// nothing that authenticates a server or a client.
func (p CertificateProfile) codeSigningOnly() bool {
	ekus := p.EffectiveEKUs()
	return contains(ekus, "codeSigning") && !contains(ekus, "serverAuth") && !contains(ekus, "clientAuth")
}

// DefaultMinRSABits is the RSA floor a profile enforces when it sets none
// (owner decision, batch 14). A profile may set a lower floor explicitly;
// that version raises a posture finding (see BelowDefaultRSAFloor).
const DefaultMinRSABits = 2048

// EffectiveMinRSABits is the RSA floor Validate enforces.
func (p CertificateProfile) EffectiveMinRSABits() int {
	if p.MinRSABits > 0 {
		return p.MinRSABits
	}
	return DefaultMinRSABits
}

// BelowDefaultRSAFloor reports an explicit RSA floor under the default.
func (p CertificateProfile) BelowDefaultRSAFloor() bool {
	return p.MinRSABits > 0 && p.MinRSABits < DefaultMinRSABits
}

// ACMEDeviceAttestationPolicy is the tenant profile's fail-closed
// device-attest-01 trust policy. TPM is the only first-stage format. The roots
// are public certificates, not secret key material; they remain operator
// supplied so a Community deployment never phones a manufacturer service.
type ACMEDeviceAttestationPolicy struct {
	Enabled             bool     `json:"enabled"`
	Format              string   `json:"format,omitempty"`
	AttestationRootsPEM []string `json:"attestation_roots_pem,omitempty"`
	AllowedIdentifiers  []string `json:"allowed_identifiers,omitempty"`
	AllowedAlgorithms   []int64  `json:"allowed_algorithms,omitempty"`
	MaxAge              Duration `json:"max_age,omitempty"`
	// Each verified attestation-certificate digest names the exact DNS names
	// this device may request. A root alone identifies a fleet, not a device.
	AttestationCertificateNames map[string][]string `json:"attestation_certificate_names,omitempty"`
}

// HostKeyAttestationPolicy is a profile's TPM requirement for host-generated
// renewals (TPM-O1). When required, the agent creates the endpoint key in its
// host's TPM, which signs the CSR, and proves it with a TPM2_Certify by an
// attestation key whose certificate chains to one of these operator roots;
// the control plane signs no other key for the profile's host renewals and
// records the certificate's custody as device-bound with that evidence. The
// roots are public certificates the operator supplies, like the ACME
// device-attest roots: nothing is fetched from a manufacturer.
type HostKeyAttestationPolicy struct {
	Required            bool     `json:"required"`
	Format              string   `json:"format,omitempty"`
	AttestationRootsPEM []string `json:"attestation_roots_pem,omitempty"`
}

// HostKeyAttestationFormatTPM is the one host key attestation format.
const HostKeyAttestationFormatTPM = "tpm"

func (p HostKeyAttestationPolicy) validate(profileID string) error {
	if !p.Required {
		return nil
	}
	if strings.TrimSpace(p.Format) != HostKeyAttestationFormatTPM {
		return fmt.Errorf("%s host_key_attestation: a required attestation's format must be %q", profileID, HostKeyAttestationFormatTPM)
	}
	if len(p.AttestationRootsPEM) == 0 {
		return fmt.Errorf("%s host_key_attestation: at least one operator attestation root is required", profileID)
	}
	for i, root := range p.AttestationRootsPEM {
		root = strings.TrimSpace(root)
		if !strings.Contains(root, "-----BEGIN CERTIFICATE-----") || !strings.Contains(root, "-----END CERTIFICATE-----") {
			return fmt.Errorf("%s host_key_attestation: root %d is not PEM certificate data", profileID, i)
		}
	}
	return nil
}

// AllowsIdentifier reports whether identifier is explicitly covered by the
// profile. A "*.example.test" entry matches one or more labels below that
// suffix, but never the bare suffix itself.
func (p ACMEDeviceAttestationPolicy) AllowsIdentifier(identifier string) bool {
	identifier = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(identifier)), ".")
	if identifier == "" {
		return false
	}
	for _, raw := range p.AllowedIdentifiers {
		allowed := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
		switch {
		case allowed == identifier:
			return true
		case strings.HasPrefix(allowed, "*."):
			suffix := strings.TrimPrefix(allowed, "*")
			if strings.HasSuffix(identifier, suffix) && len(identifier) > len(suffix) {
				return true
			}
		}
	}
	return false
}

// NormalizeACMEAuthMode returns the explicit mode, defaulting empty to
// public_trust. Unknown values are rejected instead of silently widening trust.
func NormalizeACMEAuthMode(mode ACMEAuthMode) (ACMEAuthMode, error) {
	switch m := ACMEAuthMode(strings.TrimSpace(string(mode))); m {
	case "":
		return ACMEAuthModePublicTrust, nil
	case ACMEAuthModePublicTrust, ACMEAuthModeTrustAuthenticated:
		return m, nil
	default:
		return "", fmt.Errorf("profile: unsupported acme_auth_mode %q", mode)
	}
}

// upstreamExternalCAPattern is the shape of an external CA registry ID.
var upstreamExternalCAPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// ValidateSpec checks a serialized certificate profile before it is committed to
// the event log. Served profile selection must reject unknown algorithm labels
// here, before an unsupported policy can be listed or selected later.
func ValidateSpec(spec json.RawMessage) error {
	p, _, err := Decode(spec)
	if err != nil {
		return err
	}
	return p.ValidateDefinition()
}

// ValidateStoredSpec checks a rule that an earlier release stored. It reads the rule as
// issuance does, also when the rule has a second spelling that Decode refuses today.
func ValidateStoredSpec(spec json.RawMessage) error {
	var p CertificateProfile
	if err := json.Unmarshal(spec, &p); err != nil {
		return fmt.Errorf("profile: decode certificate profile: %w", err)
	}
	return p.ValidateDefinition()
}

// canonicalDurations rewrites the lengths of time that a person wrote in days, weeks or years
// into the form that is stored, which every release reads.
func canonicalDurations(fields map[string]any) {
	rewriteDuration(fields, "max_validity")
	rewriteDuration(fields, "default_validity")
	if attestation, ok := fields["acme_device_attestation"].(map[string]any); ok {
		rewriteDuration(attestation, "max_age")
	}
}

func rewriteDuration(fields map[string]any, name string) {
	if text, ok := fields[name].(string); ok {
		fields[name] = lifetime.GoForm(text)
	}
}

// validateDefaultValidity checks the lifetime a profile gives a request that names
// none. A default that the signer's NotBefore backdate would use up, or that is
// longer than the ceiling, would make every certificate it asks for refused.
func (p CertificateProfile) validateDefaultValidity(id string) error {
	if p.DefaultValidity == 0 {
		return nil
	}
	if p.DefaultValidity < 0 {
		return fmt.Errorf("%s: default_validity must be positive", id)
	}
	if skew := crypto.IssuanceBackdateSkew(); time.Duration(p.DefaultValidity) <= skew {
		return fmt.Errorf("%s: default_validity %s leaves no usable lifetime after the %s NotBefore backdate; use a longer lifetime", id, time.Duration(p.DefaultValidity), skew)
	}
	if p.MaxValidity > 0 && p.DefaultValidity > p.MaxValidity {
		return fmt.Errorf("%s: default_validity %s is longer than max_validity %s; lower the default or raise the maximum", id, time.Duration(p.DefaultValidity), time.Duration(p.MaxValidity))
	}
	return nil
}

// label names the profile at the start of an error. A profile that is being written has
// no version yet, and often no name in its own body.
func (p CertificateProfile) label() string {
	switch {
	case p.Name == "":
		return "certificate profile"
	case p.Version == 0:
		return fmt.Sprintf("profile %q", p.Name)
	default:
		return fmt.Sprintf("profile %q v%d", p.Name, p.Version)
	}
}

// ValidateDefinition checks profile authoring-time constraints. Validate checks a
// concrete issuance request against an already-authored profile.
func (p CertificateProfile) ValidateDefinition() error {
	id := p.label()
	if _, err := NormalizeACMEAuthMode(p.ACMEAuthMode); err != nil {
		return fmt.Errorf("%s: %w", id, err)
	}
	if p.MinRSABits < 0 || p.MinECDSABits < 0 {
		return fmt.Errorf("%s: min_rsa_bits and min_ecdsa_bits must not be negative", id)
	}
	if p.EndsAt != nil && p.EndsAt.IsZero() {
		return fmt.Errorf("%s: ends_at must be a date", id)
	}
	if err := p.validateDefaultValidity(id); err != nil {
		return err
	}
	if err := p.validateApprovalScope(id); err != nil {
		return err
	}
	if err := p.ACMEDeviceAttestation.validate(id); err != nil {
		return err
	}
	if err := p.HostKeyAttestation.validate(id); err != nil {
		return err
	}
	for _, eku := range p.AllowedEKUs {
		if crypto.LeafForbiddenExtKeyUsage(eku) {
			return fmt.Errorf("%s allowed_ekus: %q is never issued on a leaf certificate", id, eku)
		}
	}
	for i, prefix := range p.AllowedURIPrefixes {
		if err := crypto.ValidateURIPrefix(prefix); err != nil {
			return fmt.Errorf("%s allowed_uri_prefixes[%d]: %w", id, i, err)
		}
	}
	if len(p.AllowedSubjectNames) > 0 {
		if !p.codeSigningOnly() {
			return fmt.Errorf("%s: allowed_subject_names belongs to a code-signing profile, whose allowed_ekus lists codeSigning and neither serverAuth nor clientAuth", id)
		}
		if len(p.AllowedSubjectNames) > maxAllowedSubjectNames {
			return fmt.Errorf("%s allowed_subject_names: at most %d names", id, maxAllowedSubjectNames)
		}
		for i, name := range p.AllowedSubjectNames {
			if strings.TrimSpace(name) == "" || len(name) > 256 || !utf8.ValidString(name) || strings.ContainsFunc(name, unicode.IsControl) {
				return fmt.Errorf("%s allowed_subject_names[%d]: a name is 1 to 256 characters without control characters", id, i)
			}
		}
	}
	if p.PublicTLS && !p.AllowsServerAuth() {
		return fmt.Errorf("%s: public_tls requires serverAuth in allowed_ekus", id)
	}
	if p.ManagedCAID != "" {
		authority, err := uuid.Parse(p.ManagedCAID)
		if err != nil || authority == uuid.Nil || authority.String() != p.ManagedCAID {
			return fmt.Errorf("%s: managed_ca_id must be a canonical authority UUID", id)
		}
		if p.UpstreamExternalCA != "" {
			return fmt.Errorf("%s: choose either managed_ca_id or upstream_external_ca", id)
		}
		if p.PublicTLS {
			return fmt.Errorf("%s: a managed private authority cannot issue publicly trusted TLS certificates", id)
		}
		if len(p.AllowedProtocols) == 0 {
			return fmt.Errorf("%s: managed_ca_id needs allowed_protocols naming one or more of acme, est, scep and cmp", id)
		}
		for _, protocol := range p.AllowedProtocols {
			switch protocol {
			case "acme", "est", "scep", "cmp":
			default:
				return fmt.Errorf("%s: managed_ca_id needs allowed_protocols naming one or more of acme, est, scep and cmp, and no other protocol", id)
			}
		}
	}
	if p.DefaultOwnerID != "" {
		owner, err := uuid.Parse(p.DefaultOwnerID)
		if err != nil || owner == uuid.Nil || owner.String() != p.DefaultOwnerID {
			return fmt.Errorf("%s: default_owner_id must be a canonical team UUID", id)
		}
	}
	if p.UpstreamExternalCA != "" && !upstreamExternalCAPattern.MatchString(p.UpstreamExternalCA) {
		return fmt.Errorf("%s: upstream_external_ca must be an external CA registry ID", id)
	}
	for _, label := range p.AllowedKeyAlgorithms {
		classification, err := crypto.ClassifyAlgorithmLabel(label)
		if err != nil {
			// CA specs and code-signing settings spell a label in lower case.
			canonical := strings.ToUpper(strings.TrimSpace(label))
			if classification, err = crypto.ClassifyAlgorithmLabel(canonical); err != nil {
				return fmt.Errorf("%s allowed_key_algorithms: %w", id, err)
			}
		}
		if classification.Kind != "signature" {
			return fmt.Errorf("%s allowed_key_algorithms: %q is a %s primitive, not a certificate signing algorithm", id, label, classification.Kind)
		}
	}
	return nil
}

func (p ACMEDeviceAttestationPolicy) validate(profileID string) error {
	if !p.Enabled {
		return nil
	}
	if strings.TrimSpace(p.Format) != "tpm" {
		return fmt.Errorf("%s acme_device_attestation: enabled format must be %q", profileID, "tpm")
	}
	if len(p.AttestationRootsPEM) == 0 {
		return fmt.Errorf("%s acme_device_attestation: at least one operator attestation root is required", profileID)
	}
	for i, root := range p.AttestationRootsPEM {
		root = strings.TrimSpace(root)
		if !strings.Contains(root, "-----BEGIN CERTIFICATE-----") || !strings.Contains(root, "-----END CERTIFICATE-----") {
			return fmt.Errorf("%s acme_device_attestation: root %d is not PEM certificate data", profileID, i)
		}
	}
	if len(p.AllowedIdentifiers) == 0 {
		return fmt.Errorf("%s acme_device_attestation: allowed_identifiers must be explicit", profileID)
	}
	for _, identifier := range p.AllowedIdentifiers {
		identifier = strings.TrimSpace(identifier)
		if identifier == "" || strings.ContainsAny(identifier, "\x00/") || (strings.Contains(identifier, "*") && !strings.HasPrefix(identifier, "*.")) {
			return fmt.Errorf("%s acme_device_attestation: invalid allowed identifier %q", profileID, identifier)
		}
	}
	if len(p.AttestationCertificateNames) == 0 || len(p.AttestationCertificateNames) > 4096 {
		return fmt.Errorf("%s acme_device_attestation: attestation_certificate_names must contain 1-4096 certificate bindings", profileID)
	}
	for digest, names := range p.AttestationCertificateNames {
		decoded, err := hex.DecodeString(digest)
		if err != nil || len(decoded) != 32 || len(digest) != 64 || digest != strings.ToLower(digest) {
			return fmt.Errorf("%s acme_device_attestation: certificate binding requires a lowercase SHA-256 digest", profileID)
		}
		if len(names) == 0 || len(names) > 16 {
			return fmt.Errorf("%s acme_device_attestation: each certificate binding requires 1-16 exact names", profileID)
		}
		seenNames := make(map[string]bool, len(names))
		for _, name := range names {
			if name == "" || len(name) > 253 || name != strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".") ||
				strings.ContainsAny(name, "\x00/*") || !p.AllowsIdentifier(name) || seenNames[name] {
				return fmt.Errorf("%s acme_device_attestation: certificate binding has an invalid or duplicate exact name", profileID)
			}
			seenNames[name] = true
		}
	}
	if len(p.AllowedAlgorithms) == 0 {
		return fmt.Errorf("%s acme_device_attestation: allowed_algorithms must be explicit", profileID)
	}
	seen := make(map[int64]bool, len(p.AllowedAlgorithms))
	for _, algorithm := range p.AllowedAlgorithms {
		if !supportedTPMCOSEAlgorithm(algorithm) {
			return fmt.Errorf("%s acme_device_attestation: unsupported TPM COSE algorithm %d", profileID, algorithm)
		}
		if seen[algorithm] {
			return fmt.Errorf("%s acme_device_attestation: duplicate TPM COSE algorithm %d", profileID, algorithm)
		}
		seen[algorithm] = true
	}
	maxAge := time.Duration(p.MaxAge)
	if maxAge <= 0 || maxAge > 24*time.Hour {
		return fmt.Errorf("%s acme_device_attestation: max_age must be greater than zero and no more than 24h", profileID)
	}
	return nil
}

func supportedTPMCOSEAlgorithm(algorithm int64) bool {
	switch algorithm {
	case -7, -35, -36, -37, -38, -39, -257, -258, -259:
		return true
	default:
		return false
	}
}

// sizedKeyAlgorithm names a request key the way sized profile labels do:
// "ECDSA-P256" or "RSA-3072". Other families keep their name.
func sizedKeyAlgorithm(family string, bits int) string {
	switch family {
	case "ECDSA":
		return fmt.Sprintf("ECDSA-P%d", bits)
	case "RSA":
		return fmt.Sprintf("RSA-%d", bits)
	default:
		return family
	}
}

// keyAlgorithmAllowed reports whether a profile's allowed labels admit a
// request key. A family label ("ECDSA", "RSA") admits every size of that
// family; a sized label ("ECDSA-P256", "RSA-3072") admits exactly that size.
// Both are accepted when a profile is saved, so both must match here.
func keyAlgorithmAllowed(allowed []string, family string, bits int) bool {
	sized := sizedKeyAlgorithm(family, bits)
	for _, label := range allowed {
		label = strings.TrimSpace(label)
		if strings.EqualFold(label, family) || strings.EqualFold(label, sized) {
			return true
		}
	}
	return false
}

// Request is the backend-agnostic view of an issuance request to validate.
type Request struct {
	KeyAlgorithm   string        // from internal/crypto.CSRInfo
	KeyBits        int           // from internal/crypto.CSRInfo
	RequestedEKUs  []string      // EKUs the caller asks for
	DeploymentEKUs []string      // the deployment leaf profile's EKU allow-list, when it sets one
	PlatformCA     bool          // the platform's issuing CA signs the leaf: it signs no timeStamping leaf
	TTL            time.Duration // requested validity
	DNSNames       []string      // SANs
	IPAddresses    []string      // SAN iPAddresses
	EmailAddresses []string      // SAN rfc822Names
	URIs           []string      // SAN uniformResourceIdentifiers
	Protocol       string        // "api" | "acme" | "est" | "scep" | "cmp" | ...
	// Now is the time the request is judged at; zero means the present.
	Now time.Time
}

// DefaultLifetime is the lifetime of a certificate when neither the request nor
// the profile names one.
const DefaultLifetime = 30 * 24 * time.Hour

// Lifetime is the validity a certificate gets and why it is not the one wanted.
type Lifetime struct {
	Requested time.Duration // what the request, or the profile's default, asked for
	Effective time.Duration // what the certificate gets
	Reason    string        // empty when Effective equals Requested
}

// LifetimeFor decides the validity of a certificate under this profile.
// requested is zero when the client names none: the profile's default_validity
// applies, or 30 days. A client that names one gets it, up to max_validity, or,
// with no maximum, up to 30 days or the profile's default when that is longer.
func (p CertificateProfile) LifetimeFor(requested time.Duration) Lifetime {
	maximum := time.Duration(p.MaxValidity)
	if requested <= 0 {
		requested = time.Duration(p.DefaultValidity)
		if requested <= 0 {
			requested = DefaultLifetime
		}
		if maximum > 0 && requested > maximum {
			return Lifetime{Requested: requested, Effective: maximum, Reason: fmt.Sprintf("%s caps validity at %s", p.label(), maximum)}
		}
		return Lifetime{Requested: requested, Effective: requested}
	}
	ceiling := maximum
	cause := fmt.Sprintf("%s caps validity at %s", p.label(), maximum)
	if ceiling <= 0 {
		ceiling = max(DefaultLifetime, time.Duration(p.DefaultValidity))
		cause = fmt.Sprintf("the longest lifetime a request may name is %s; set default_validity or max_validity on the profile to allow more", ceiling)
	}
	if requested > ceiling {
		return Lifetime{Requested: requested, Effective: ceiling, Reason: cause}
	}
	return Lifetime{Requested: requested, Effective: requested}
}

// RequestContext is what a request carries besides its CSR: where it comes from
// and the lifetime it asks for.
type RequestContext struct {
	Protocol       string        // "api", "acme", "est", ...; empty for an administrative action
	TTL            time.Duration // requested validity
	DeploymentEKUs []string      // the deployment leaf profile's EKU allow-list, when it sets one
	PlatformCA     bool          // the platform's issuing CA signs the leaf
}

// IntendedEKUs is the extended key usages a leaf gets: those the CSR asks for,
// or, when it asks for none, the profile's list.
func IntendedEKUs(requested, allowed []string) []string {
	if len(requested) > 0 {
		return slices.Clone(requested)
	}
	if len(allowed) == 0 {
		return nil
	}
	return slices.Clone(allowed)
}

// RequestFromCSR turns an inspected CSR into the request Validate checks. Every
// path that decides whether this profile admits a CSR builds its request here, so
// the request that is refused when it is made and the one refused when it is
// signed cannot differ. fallbackNames stand in for a CSR without DNS names.
func (p CertificateProfile) RequestFromCSR(info crypto.CSRInfo, fallbackNames []string, ctx RequestContext) Request {
	names := slices.Clone(info.DNSNames)
	if len(names) == 0 {
		names = slices.Clone(fallbackNames)
	}
	return Request{
		KeyAlgorithm:   info.KeyAlgorithm,
		KeyBits:        info.KeyBits,
		RequestedEKUs:  IntendedEKUs(info.RequestedEKUs, p.AllowedEKUs),
		DeploymentEKUs: ctx.DeploymentEKUs,
		PlatformCA:     ctx.PlatformCA,
		TTL:            ctx.TTL,
		DNSNames:       names,
		IPAddresses:    info.IPAddresses,
		EmailAddresses: info.EmailAddresses,
		URIs:           info.URIs,
		Protocol:       ctx.Protocol,
	}
}

// Refusal is a request the certificate profile refuses (P15-L10), as
// opposed to a profile that cannot be evaluated. Identifier is true when what
// it refuses is a name the request asks for: an enrollment protocol answers
// that as a refused identifier, and any other refusal as an unacceptable
// request.
type Refusal struct {
	Identifier bool
	// Key marks a refusal of the request's key type or size, so an enrollment
	// protocol can tell the device which key to replace.
	Key    bool
	reason string
	cause  error
}

func (r *Refusal) Error() string { return r.reason }

// Unwrap is the error that kept a name from being evaluated, if any.
func (r *Refusal) Unwrap() error { return r.cause }

// RefusedNames is a refusal of the requested names by the issuing CA instead of a profile.
// An enrollment protocol answers both alike.
func RefusedNames(cause error) error {
	return &Refusal{Identifier: true, reason: cause.Error(), cause: cause}
}

// refuseKey is refuse for a key that the rule does not accept.
func refuseKey(format string, args ...any) error {
	err := refuse(false, format, args...).(*Refusal)
	err.Key = true
	return err
}

// KeyRefusalDetail says why a rule refused the request's key, or returns "" when
// err is no such refusal.
func KeyRefusalDetail(err error) string {
	var refusal *Refusal
	if errors.As(err, &refusal) && refusal.Key {
		return refusal.reason
	}
	return ""
}

// refuse builds a Refusal from a format, keeping a wrapped cause.
func refuse(identifier bool, format string, args ...any) error {
	err := fmt.Errorf(format, args...)
	return &Refusal{Identifier: identifier, reason: err.Error(), cause: errors.Unwrap(err)}
}

// Validate returns nil if r satisfies p, or a descriptive error naming the first
// violation (so a rejection has a clear reason — S8.1 acceptance). It enforces by
// construction, never "best effort".
func (p CertificateProfile) Validate(r Request) error {
	id := p.label()

	now := r.Now
	if now.IsZero() {
		now = time.Now()
	}
	if p.EndedAt(now) {
		return refuse(false, "%s ended on %s and issues nothing now. Ask for a new rule, or have its end date moved", id, p.EndsAt.UTC().Format("2006-01-02"))
	}

	if err := p.ValidateRequestMetadata(r); err != nil {
		return err
	}
	if len(p.AllowedKeyAlgorithms) > 0 && !keyAlgorithmAllowed(p.AllowedKeyAlgorithms, r.KeyAlgorithm, r.KeyBits) {
		return refuseKey("%s does not allow key algorithm %q (allowed: %s)", id, sizedKeyAlgorithm(r.KeyAlgorithm, r.KeyBits), strings.Join(p.AllowedKeyAlgorithms, ", "))
	}
	switch r.KeyAlgorithm {
	case "RSA":
		if floor := p.EffectiveMinRSABits(); r.KeyBits < floor {
			if p.MinRSABits == 0 {
				return refuseKey("%s refuses this key: RSA-%d is below the %d bits that this rule asks for (the default when min_rsa_bits is unset)", id, r.KeyBits, floor)
			}
			return refuseKey("%s refuses this key: RSA-%d is below the %d bits that this rule asks for", id, r.KeyBits, floor)
		}
	case "ECDSA":
		if p.MinECDSABits > 0 && r.KeyBits < p.MinECDSABits {
			return refuseKey("%s refuses this key: a %d-bit curve is below the %d bits that this rule asks for", id, r.KeyBits, p.MinECDSABits)
		}
	}
	// CR-052: a profile stored before profile writes refused ocspSigning and
	// anyExtendedKeyUsage issues nothing until they are removed.
	for _, eku := range p.AllowedEKUs {
		if crypto.LeafForbiddenExtKeyUsage(eku) {
			return refuse(false, "%s lists extended key usage %q, which is never issued on a leaf certificate", id, eku)
		}
	}
	allowed := p.EffectiveEKUs()
	for _, eku := range r.RequestedEKUs {
		if crypto.LeafForbiddenExtKeyUsage(eku) {
			return refuse(false, "%s: extended key usage %q is never issued on a leaf certificate", id, eku)
		}
		if !contains(allowed, eku) {
			return refuse(false, "%s does not allow extended key usage %q (allowed: %s)", id, eku, strings.Join(allowed, ", "))
		}
		if len(r.DeploymentEKUs) > 0 && !contains(r.DeploymentEKUs, eku) {
			return refuse(false, "%s: the deployment does not allow extended key usage %q (allowed: %s)", id, eku, strings.Join(r.DeploymentEKUs, ", "))
		}
		// The platform's own TSA certificate anchors trstctl's audit trail, and
		// its verifier trusts a timeStamping end entity of that CA (CR-052).
		if r.PlatformCA && crypto.TimeStampingExtKeyUsage(eku) {
			return refuse(false, "%s: the platform issuing CA never signs extended key usage %q; issue it from a tenant-managed CA", id, eku)
		}
	}
	return nil
}

// ValidateRequestMetadata checks the protocol, validity and subject names before
// a key or CSR exists. It performs no I/O. Issuance must still call Validate with
// the actual CSR to enforce key strength and requested extended key usages.
func (p CertificateProfile) ValidateRequestMetadata(r Request) error {
	id := p.label()
	if len(p.AllowedProtocols) > 0 && r.Protocol != "" && !contains(p.AllowedProtocols, r.Protocol) {
		return refuse(false, "%s does not permit enrollment protocol %q, only %s", id, r.Protocol, strings.Join(p.AllowedProtocols, ", "))
	}
	if p.MaxValidity > 0 && r.TTL > time.Duration(p.MaxValidity) {
		return refuse(false, "%s caps validity at %s, requested %s", id, time.Duration(p.MaxValidity), r.TTL)
	}
	sanPolicy := p.hasSANPolicy()
	if len(p.AllowedIPCIDRs) > 0 {
		if _, err := parseCIDRSet(p.AllowedIPCIDRs); err != nil {
			return fmt.Errorf("%s has invalid allowed IP CIDR policy: %w", id, err)
		}
	}
	for _, dns := range r.DNSNames {
		// Also enforce the version used by the signer, which may be newer
		// than the one that admitted the ACME challenge.
		if r.Protocol == "acme" && strings.HasPrefix(dns, "*.") && !p.AllowWildcards {
			return refuse(true, "%s requires allow_wildcards for ACME wildcard issuance", id)
		}
		if len(p.AllowedDNSSuffixes) == 0 {
			if sanPolicy {
				return refuse(true, "%s does not permit DNS SAN %q (no allowed DNS suffixes configured)", id, dns)
			}
			continue
		}
		if !crypto.HostnameSyntaxOK(dns) {
			return refuse(true, "%s does not permit DNS SAN %q (not a valid hostname)", id, dns)
		}
		if !suffixAllowed(dns, p.AllowedDNSSuffixes) {
			return refuse(true, "%s does not permit DNS SAN %q (allowed suffixes: %s)", id, dns, strings.Join(p.AllowedDNSSuffixes, ", "))
		}
	}
	for _, ip := range r.IPAddresses {
		if len(p.AllowedIPCIDRs) == 0 {
			if sanPolicy {
				return refuse(true, "%s does not permit IP SAN %q (no allowed IP CIDRs configured)", id, ip)
			}
			continue
		}
		if ok, err := ipAllowed(ip, p.AllowedIPCIDRs); err != nil {
			return refuse(true, "%s cannot evaluate IP SAN %q: %w", id, ip, err)
		} else if !ok {
			return refuse(true, "%s does not permit IP SAN %q (allowed CIDRs: %s)", id, ip, strings.Join(p.AllowedIPCIDRs, ", "))
		}
	}
	for _, email := range r.EmailAddresses {
		if len(p.AllowedEmailDomains) == 0 {
			if sanPolicy {
				return refuse(true, "%s does not permit email SAN %q (no allowed email domains configured)", id, email)
			}
			continue
		}
		if !emailAllowed(email, p.AllowedEmailDomains) {
			return refuse(true, "%s does not permit email SAN %q (allowed domains: %s)", id, email, strings.Join(p.AllowedEmailDomains, ", "))
		}
	}
	for _, uri := range r.URIs {
		if len(p.AllowedURIPrefixes) == 0 {
			if sanPolicy {
				return refuse(true, "%s does not permit URI SAN %q (no allowed URI prefixes configured)", id, uri)
			}
			continue
		}
		if !uriPrefixAllowed(uri, p.AllowedURIPrefixes) {
			return refuse(true, "%s does not permit URI SAN %q (allowed prefixes: %s)", id, uri, strings.Join(p.AllowedURIPrefixes, ", "))
		}
	}
	return nil
}

func (p CertificateProfile) hasSANPolicy() bool {
	return len(p.AllowedDNSSuffixes)+len(p.AllowedIPCIDRs)+len(p.AllowedEmailDomains)+len(p.AllowedURIPrefixes) > 0
}

func contains(set []string, v string) bool {
	for _, s := range set {
		if s == v {
			return true
		}
	}
	return false
}

// suffixAllowed reports whether dns is permitted by one of the configured
// suffixes, matching on label boundaries only (RFC 5280 §4.2.1.10 dNSName
// semantics). A suffix "example.com" permits exactly "example.com" and any
// proper subdomain "<label>.example.com"; it must NOT match "notexample.com" or
// "evil-example.com" the way a bare strings.HasSuffix would. This mirrors the
// crypto-layer dnsPermitted matcher (PKIGOV-005 / CORRECT-004).
func suffixAllowed(dns string, suffixes []string) bool {
	dns = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(dns)), ".")
	for _, suf := range suffixes {
		suf = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(strings.TrimPrefix(suf, "."))), ".")
		if suf == "" {
			continue
		}
		if dns == suf || strings.HasSuffix(dns, "."+suf) {
			return true
		}
	}
	return false
}

func ipAllowed(raw string, cidrs []string) (bool, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return false, fmt.Errorf("invalid IP address: %w", err)
	}
	prefixes, err := parseCIDRSet(cidrs)
	if err != nil {
		return false, err
	}
	for _, pfx := range prefixes {
		if pfx.Contains(addr) {
			return true, nil
		}
	}
	return false, nil
}

func parseCIDRSet(cidrs []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, raw := range cidrs {
		pfx, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil {
			return nil, fmt.Errorf("%q is not a CIDR prefix: %w", raw, err)
		}
		out = append(out, pfx)
	}
	return out, nil
}

func emailAllowed(email string, domains []string) bool {
	at := strings.LastIndex(email, "@")
	if at <= 0 || at == len(email)-1 {
		return false
	}
	return suffixAllowed(email[at+1:], domains)
}

func uriPrefixAllowed(uri string, prefixes []string) bool {
	return crypto.URIPrefixPermitted(uri, prefixes)
}

// Duration is a JSON-friendly time.Duration that (un)marshals as a Go duration
// string ("2160h"), so stored profiles are human-readable.
type Duration time.Duration

func (d Duration) MarshalJSON() ([]byte, error) {
	return []byte(`"` + time.Duration(d).String() + `"`), nil
}

func (d *Duration) UnmarshalJSON(b []byte) error {
	s := strings.Trim(string(b), `"`)
	if s == "" || s == "0" {
		*d = 0
		return nil
	}
	parsed, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("profile: invalid duration %q: write one in hours such as 2160h", s)
	}
	*d = Duration(parsed)
	return nil
}

// LeafProfile applies the tenant policy to an issuer-specific signing template.
func (prof CertificateProfile) LeafProfile(base crypto.LeafProfile, intendedEKUs []string) crypto.LeafProfile {
	out := base
	// The signer enforces the same subject-key floors the profile names (C0460).
	if prof.MinRSABits > 0 {
		out.MinRSABits = prof.MinRSABits
	}
	if prof.MinECDSABits > 0 {
		out.MinECBits = prof.MinECDSABits
	}
	if prof.MaxValidity > 0 {
		max := time.Duration(prof.MaxValidity)
		if out.MaxValidity == 0 || max < out.MaxValidity {
			out.MaxValidity = max
		}
	}
	if len(intendedEKUs) > 0 {
		out.AllowedExtKeyUsage = slices.Clone(intendedEKUs)
	}
	if len(prof.AllowedDNSSuffixes) > 0 && len(out.PermittedDNSSuffixes) == 0 {
		out.PermittedDNSSuffixes = slices.Clone(prof.AllowedDNSSuffixes)
	}
	if len(prof.AllowedIPCIDRs) > 0 && len(out.PermittedIPCIDRs) == 0 {
		out.PermittedIPCIDRs = slices.Clone(prof.AllowedIPCIDRs)
	}
	if len(prof.AllowedEmailDomains) > 0 && len(out.PermittedEmailDomains) == 0 {
		out.PermittedEmailDomains = slices.Clone(prof.AllowedEmailDomains)
	}
	if len(prof.AllowedURIPrefixes) > 0 && len(out.PermittedURIPrefixes) == 0 {
		out.PermittedURIPrefixes = slices.Clone(prof.AllowedURIPrefixes)
	}
	if prof.codeSigningOnly() {
		out.AuthorizedSubjectNames = slices.Clone(prof.AllowedSubjectNames)
	}
	return out
}
