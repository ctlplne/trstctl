// SPDX-License-Identifier: BUSL-1.1

// Package license implements trstctl's offline edition checks.
//
// The package deliberately lives in core so "no phone-home" licensing is
// auditable: a configured license file is verified locally against public keys
// baked into the binary at release time. No license file means Community. A
// configured but corrupt or untrusted file fails startup loudly. An expired file
// loads and walks the grace ladder so commercial read paths remain observable.
package license

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"trstctl.com/trstctl/internal/crypto"
)

// Tier names an edition.
type Tier string

const (
	TierCommunity  Tier = "community"
	TierEnterprise Tier = "enterprise"
	TierProvider   Tier = "provider"
)

// Feature is a license-gated capability.
type Feature string

const (
	// FeatureFIPS is documented in the Enterprise row as an artifact-gated
	// distribution posture. Runtime code must report FIPS posture through
	// internal/crypto, not branch on Manager.Has(FeatureFIPS).
	FeatureFIPS            Feature = "fips"
	FeatureHASupport       Feature = "ha_support"
	FeatureBYOK            Feature = "byok"
	FeatureGovernance      Feature = "governance"
	FeatureEnterpriseSSO   Feature = "enterprise_sso"
	FeatureAuditCompliance Feature = "audit_compliance"
	// FeaturePAMRecordingSearch is search across session recordings. Opening,
	// replaying, verifying, exporting and holding one recording stay free.
	FeaturePAMRecordingSearch Feature = "pam_recording_search"
	// FeatureEstateCBOM is one picture of the cryptography of several
	// installations. The CBOM of one installation is free.
	FeatureEstateCBOM Feature = "estate_cbom"
	// FeatureCMDBSync keeps ServiceNow's configuration database up to date
	// after every lifecycle change. The certificate export and the reading of
	// owners stay free.
	FeatureCMDBSync Feature = "cmdb_sync"
	// FeaturePAMCases is the investigation of privileged access as a case.
	// Opening, verifying, exporting and holding a recording stay in Community.
	FeaturePAMCases Feature = "pam_cases"
	// FeatureAccessCampaigns is access reviews that come back on a schedule, with
	// reviewers by rule, exceptions and proof of withdrawal. A review that
	// somebody starts by hand is free.
	FeatureAccessCampaigns Feature = "access_campaigns"
	// FeaturePolicyFleet brings one set of rules to several installations.
	// Change sets, their preview and approval inside one installation are free.
	FeaturePolicyFleet Feature = "policy_fleet"
	// FeatureADCSForests migrates the certificates of several Active Directory
	// forests in approved waves. Discovery, template modernization and migration
	// inside one forest are free.
	FeatureADCSForests Feature = "adcs_forests"
	// FeatureApplianceHSM renews certificates with keys made in the HSM of an
	// appliance. Refusing to replace such a key with a software key is free.
	FeatureApplianceHSM    Feature = "appliance_hsm"
	FeatureProviderPlane   Feature = "provider_plane"
	FeatureMetering        Feature = "metering"
	FeatureWhiteLabel      Feature = "white_label"
	FeatureSiloedIsolation Feature = "siloed_isolation"
)

// tierFeatures is the only feature-to-tier table in the codebase. The core
// families (PCAS, AGID, XREC, VDEC) and PQC are not features: they ship in the
// BSL core and attach in every build (cmd/trstctl/attach_families.go).
var tierFeatures = map[Tier][]Feature{
	TierEnterprise: {FeatureFIPS, FeatureHASupport, FeatureBYOK, FeatureGovernance, FeatureEnterpriseSSO, FeatureAuditCompliance, FeaturePAMRecordingSearch, FeatureEstateCBOM, FeatureCMDBSync, FeaturePAMCases, FeatureAccessCampaigns, FeaturePolicyFleet, FeatureADCSForests, FeatureApplianceHSM},
	TierProvider:   {FeatureProviderPlane, FeatureMetering, FeatureWhiteLabel, FeatureSiloedIsolation},
}

var tierOrder = []Tier{TierEnterprise, TierProvider}

// tierParents defines edition inheritance. Provider is the MSP/resale tier, so
// one Provider license unlocks every Enterprise feature plus Provider-only
// control-plane features. Keep inheritance here beside the feature-to-tier table
// so attachEE remains the single activation seam (AN-9).
var tierParents = map[Tier][]Tier{
	TierProvider: {TierEnterprise},
}

// Right is a commercial use permission derived from the signed tier. It is not
// a separately editable claim: changing the use rights requires issuing a new
// signed license with a different tier.
type Right string

const (
	RightSelfHost       Right = "self_host"
	RightManagedService Right = "managed_service"
	RightResale         Right = "resale"
)

// tierRights is the single tier-to-use-rights table. The core remains usable
// under its repository license (BUSL-1.1); these rows describe the supported product motion
// and the commercial ee/ rights carried by a signed tier. Provider adds the right
// to operate the commercial feature set for customers and resell that service.
var tierRights = map[Tier][]Right{
	TierCommunity:  {RightSelfHost},
	TierEnterprise: {RightSelfHost},
	TierProvider:   {RightSelfHost, RightManagedService, RightResale},
}

// TierFeatures returns a copy of the feature set for a tier.
func TierFeatures(t Tier) []Feature {
	return append([]Feature(nil), tierFeatures[t]...)
}

// EffectiveTierFeatures returns direct and inherited features for a tier.
func EffectiveTierFeatures(t Tier) []Feature {
	var out []Feature
	seen := make(map[Feature]struct{})
	var addTier func(Tier)
	addTier = func(current Tier) {
		for _, parent := range tierParents[current] {
			addTier(parent)
		}
		for _, feature := range tierFeatures[current] {
			if _, ok := seen[feature]; ok {
				continue
			}
			seen[feature] = struct{}{}
			out = append(out, feature)
		}
	}
	addTier(t)
	return out
}

// TierRights returns a copy of the commercial use rights for a tier.
func TierRights(t Tier) []Right {
	return append([]Right(nil), tierRights[t]...)
}

// AllFeatures returns every table feature in stable tier declaration order.
func AllFeatures() []Feature {
	var out []Feature
	for _, tier := range tierOrder {
		out = append(out, tierFeatures[tier]...)
	}
	return out
}

// FeatureTier returns the default tier that grants f, or Community when f is
// only an explicit extra or is unknown to the current table.
func FeatureTier(f Feature) Tier {
	for _, tier := range tierOrder {
		for _, granted := range tierFeatures[tier] {
			if granted == f {
				return tier
			}
		}
	}
	return TierCommunity
}

// Environment names the production meaning of one control-plane deployment.
type Environment string

const (
	EnvironmentProduction    Environment = "production"
	EnvironmentNonProduction Environment = "non_production"
)

// BundledNonProductionDeployments is the public Enterprise/Provider promise.
// Keep the signed-claim validator, editions API, console, and editions docs pinned
// to this one constant so the product cannot sell three while enforcing two.
const BundledNonProductionDeployments = 3

// DeploymentEntitlement is signed into a license. Each ID is an installation
// ID: a random value the control plane mints at its first start and keeps in
// its own database (C0432). An operator cannot choose it, so a license file
// copied to another installation matches no slot there. Copying the whole
// database copies the ID with it; that is a backup restore, and running both
// copies at once is a contract matter this offline check cannot see.
type DeploymentEntitlement struct {
	ProductionDeploymentID     string   `json:"production_deployment_id"`
	NonProductionDeploymentIDs []string `json:"non_production_deployment_ids,omitempty"`
	NonProductionAllowance     int      `json:"non_production_allowance"`
}

// InstallIDPrefix starts every installation ID.
const InstallIDPrefix = "tci-"

// LicenseVersion is the only license version this build accepts. Versions 1
// and 2 bound nothing or an operator-chosen name and are refused (C0432).
const LicenseVersion = 3

// ClockSkewAllowance is how far before its issue time a license is still
// honored, to tolerate a clock that runs a little behind.
const ClockSkewAllowance = 24 * time.Hour

// NewInstallID mints an installation ID: the prefix and 128 random bits.
func NewInstallID() (string, error) {
	raw, err := crypto.RandomBytes(16)
	if err != nil {
		return "", fmt.Errorf("license: mint installation id: %w", err)
	}
	return InstallIDPrefix + hex.EncodeToString(raw), nil
}

// ValidInstallID reports whether id has the minted form.
func ValidInstallID(id string) bool {
	rest, ok := strings.CutPrefix(id, InstallIDPrefix)
	if !ok || len(rest) != 32 {
		return false
	}
	for i := 0; i < len(rest); i++ {
		c := rest[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// DeploymentIdentity is what the running installation is: its minted ID and,
// optionally, the environment its operator expects. The environment is
// decided by the signed slot the ID matches; a stated one must agree.
type DeploymentIdentity struct {
	ID          string      `json:"deployment_id"`
	Environment Environment `json:"environment"`
}

// Claims is the signed license payload. It signs one production installation
// and the named non-production installations that share its commercial
// entitlement. IssuedAt is also the license's not-before time.
type Claims struct {
	V                     int                    `json:"v"`
	ID                    string                 `json:"id"`
	Customer              string                 `json:"customer"`
	Tier                  Tier                   `json:"tier"`
	Features              []Feature              `json:"features,omitempty"`
	TenantBand            int                    `json:"tenant_band,omitempty"`
	DeploymentEntitlement *DeploymentEntitlement `json:"environment_entitlement,omitempty"`
	IssuedAt              time.Time              `json:"issued_at"`
	ExpiresAt             time.Time              `json:"expires_at"`
}

// File is the on-disk envelope: exact base64 payload bytes and a detached
// Ed25519 signature over those bytes.
type File struct {
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
}

// GracePeriod is the full-function window after expiry before commercial
// features degrade to read-only.
const GracePeriod = 30 * 24 * time.Hour

// State is the license lifecycle.
type State string

const (
	StateCommunity State = "community"
	StateActive    State = "active"
	StateGrace     State = "grace"
	StateReadOnly  State = "read_only"
)

// Mode is one feature's effective enforcement posture.
type Mode string

const (
	ModeEnabled  Mode = "enabled"
	ModeReadOnly Mode = "read_only"
	ModeOff      Mode = "off"
)

// Manager answers edition questions for one loaded license. It is immutable
// after construction; tests replace clock to prove the grace ladder.
type Manager struct {
	claims     *Claims
	clock      func() time.Time
	deployment *DeploymentIdentity
	// floorUnixNano is the latest time this installation has recorded seeing.
	// The license clock never reads earlier, so setting the system clock back
	// does not revive an expired license (C0432).
	floorUnixNano atomic.Int64
	// installID is this installation's ID, shown to the operator so they can
	// ask for a license that names it. Set for Community too.
	installID string
}

// WithInstallID records the installation's ID for the Editions view. It is
// called once, at startup, before the manager is shared.
func (m *Manager) WithInstallID(id string) *Manager {
	if m != nil {
		m.installID = id
	}
	return m
}

// SetClockFloor raises the earliest time the license clock can read. A value
// below the current floor is ignored.
func (m *Manager) SetClockFloor(floor time.Time) {
	if m == nil || floor.IsZero() {
		return
	}
	next := floor.UnixNano()
	for {
		current := m.floorUnixNano.Load()
		if next <= current || m.floorUnixNano.CompareAndSwap(current, next) {
			return
		}
	}
}

// now is the license clock: the system clock, never earlier than the floor.
func (m *Manager) now() time.Time {
	now := m.clock()
	if floor := m.floorUnixNano.Load(); floor > now.UnixNano() {
		return time.Unix(0, floor).UTC()
	}
	return now
}

// NotYetValid reports a license whose issue time is still ahead of the
// license clock by more than the skew allowance.
func (m *Manager) NotYetValid() bool {
	if m == nil || m.claims == nil {
		return false
	}
	return m.now().Before(m.claims.IssuedAt.Add(-ClockSkewAllowance))
}

// Community returns the keyless/default-open manager.
func Community() *Manager {
	return &Manager{clock: time.Now}
}

// Verify validates a license file against trusted PEM public keys and returns
// signed claims. Ed25519 verification routes through internal/crypto.
func Verify(raw []byte, trustedPubPEMs [][]byte) (*Claims, error) {
	if len(trustedPubPEMs) == 0 {
		return nil, fmt.Errorf("license: no trusted license keys are baked into this build")
	}
	var file File
	if err := json.Unmarshal(raw, &file); err != nil {
		return nil, fmt.Errorf("license: malformed license file: %w", err)
	}
	payload, err := base64.StdEncoding.DecodeString(file.Payload)
	if err != nil {
		return nil, fmt.Errorf("license: malformed payload encoding: %w", err)
	}
	sig, err := base64.StdEncoding.DecodeString(file.Signature)
	if err != nil {
		return nil, fmt.Errorf("license: malformed signature encoding: %w", err)
	}
	verified := false
	for _, pemBytes := range trustedPubPEMs {
		pubDER, err := crypto.ParseEd25519PublicKeyPEM(pemBytes)
		if err != nil {
			continue
		}
		if err := crypto.VerifyEd25519(pubDER, payload, sig); err == nil {
			verified = true
			break
		}
	}
	if !verified {
		return nil, fmt.Errorf("license: signature verification failed")
	}
	var claims Claims
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, fmt.Errorf("license: malformed claims: %w", err)
	}
	if err := validateClaims(claims); err != nil {
		return nil, err
	}
	return &claims, nil
}

func validateClaims(claims Claims) error {
	if claims.V == 1 || claims.V == 2 {
		return fmt.Errorf("license: version %d licenses are no longer accepted; ask for a version %d license bound to this installation's ID (trstctl license install-id prints it)", claims.V, LicenseVersion)
	}
	if claims.V != LicenseVersion {
		return fmt.Errorf("license: unsupported license version %d", claims.V)
	}
	if claims.Tier != TierEnterprise && claims.Tier != TierProvider {
		return fmt.Errorf("license: unknown tier %q", claims.Tier)
	}
	if claims.IssuedAt.IsZero() || claims.ExpiresAt.IsZero() || !claims.ExpiresAt.After(claims.IssuedAt) {
		return fmt.Errorf("license: invalid validity window")
	}
	if claims.TenantBand < 0 {
		return fmt.Errorf("license: managed customer band cannot be negative")
	}
	if err := validateDeploymentEntitlement(claims.DeploymentEntitlement); err != nil {
		return err
	}
	return nil
}

// ValidateClaims applies the same strict schema checks used after signature
// verification. The vendor-side helper calls it before signing so it cannot mint
// an unusable or over-allocated file and discover that only at customer startup.
func ValidateClaims(claims Claims) error {
	return validateClaims(claims)
}

func validateDeploymentEntitlement(entitlement *DeploymentEntitlement) error {
	if entitlement == nil {
		return fmt.Errorf("license: an environment entitlement is required")
	}
	if err := validateDeploymentID(entitlement.ProductionDeploymentID); err != nil {
		return fmt.Errorf("license: production deployment id: %w", err)
	}
	if entitlement.NonProductionAllowance != BundledNonProductionDeployments {
		return fmt.Errorf("license: non-production allowance must be %d", BundledNonProductionDeployments)
	}
	if len(entitlement.NonProductionDeploymentIDs) > entitlement.NonProductionAllowance {
		return fmt.Errorf("license: %d non-production deployments exceed allowance %d", len(entitlement.NonProductionDeploymentIDs), entitlement.NonProductionAllowance)
	}
	seen := map[string]struct{}{entitlement.ProductionDeploymentID: {}}
	for _, id := range entitlement.NonProductionDeploymentIDs {
		if err := validateDeploymentID(id); err != nil {
			return fmt.Errorf("license: non-production deployment id: %w", err)
		}
		if _, duplicate := seen[id]; duplicate {
			return fmt.Errorf("license: deployment id %q is duplicated across environment slots", id)
		}
		seen[id] = struct{}{}
	}
	return nil
}

func validateDeploymentID(id string) error {
	if id == "" {
		return fmt.Errorf("installation id is required")
	}
	if !ValidInstallID(id) {
		return fmt.Errorf("must be an installation ID as trstctl license install-id prints it (%s and 32 hex digits)", InstallIDPrefix)
	}
	return nil
}

// Load reads and verifies a configured license. Empty path is Community.
func Load(path string, trustedPubPEMs [][]byte) (*Manager, error) {
	if path == "" {
		return Community(), nil
	}
	raw, err := os.ReadFile(path) // #nosec G304 -- operator-supplied license file path (CWE-22)
	if err != nil {
		return nil, fmt.Errorf("license: read %s: %w", path, err)
	}
	claims, err := Verify(raw, trustedPubPEMs)
	if err != nil {
		return nil, err
	}
	return &Manager{claims: claims, clock: time.Now}, nil
}

// LoadForDeployment verifies a license and binds it to this installation. It
// fails closed unless the installation ID matches one signed slot; the slot
// decides the environment, and an environment the operator stated must agree.
func LoadForDeployment(path string, trustedPubPEMs [][]byte, identity DeploymentIdentity) (*Manager, error) {
	manager, err := Load(path, trustedPubPEMs)
	if err != nil {
		return nil, err
	}
	if manager.claims == nil {
		return manager, nil
	}
	if err := validateDeploymentID(identity.ID); err != nil {
		return nil, fmt.Errorf("license: installation id: %w", err)
	}
	if identity.Environment != "" && identity.Environment != EnvironmentProduction && identity.Environment != EnvironmentNonProduction {
		return nil, fmt.Errorf("license: environment must be production or non_production")
	}
	entitlement := manager.claims.DeploymentEntitlement
	slot := Environment("")
	if identity.ID == entitlement.ProductionDeploymentID {
		slot = EnvironmentProduction
	}
	for _, id := range entitlement.NonProductionDeploymentIDs {
		if identity.ID == id {
			slot = EnvironmentNonProduction
		}
	}
	if slot == "" {
		return nil, fmt.Errorf("license: this installation (%s) is not named in the license; send that ID to have a license issued for it", identity.ID)
	}
	if identity.Environment != "" && identity.Environment != slot {
		return nil, fmt.Errorf("license: installation %s is licensed as %s, not %s", identity.ID, slot, identity.Environment)
	}
	identity.Environment = slot
	manager.deployment = &identity
	manager.installID = identity.ID
	return manager, nil
}

// Sign serializes claims and signs the exact payload bytes with a PEM Ed25519
// private key. It is used by the vendor-side trstctl-license tool and tests.
func Sign(claims Claims, privPEM []byte) ([]byte, error) {
	payload, err := json.Marshal(claims)
	if err != nil {
		return nil, fmt.Errorf("license: marshal claims: %w", err)
	}
	sig, err := crypto.SignEd25519(privPEM, payload)
	if err != nil {
		return nil, fmt.Errorf("license: sign: %w", err)
	}
	file := File{
		Payload:   base64.StdEncoding.EncodeToString(payload),
		Signature: base64.StdEncoding.EncodeToString(sig),
	}
	return json.MarshalIndent(file, "", "  ")
}

// State reports the lifecycle state at the manager's clock.
func (m *Manager) State() State {
	if m == nil || m.claims == nil {
		return StateCommunity
	}
	now := m.now()
	if m.NotYetValid() {
		// Not refused: a wrong clock should not keep the control plane down.
		return StateReadOnly
	}
	if now.Before(m.claims.ExpiresAt) {
		return StateActive
	}
	if now.Before(m.claims.ExpiresAt.Add(GracePeriod)) {
		return StateGrace
	}
	return StateReadOnly
}

// Tier returns the current tier, Community when unlicensed.
func (m *Manager) Tier() Tier {
	if m == nil || m.claims == nil {
		return TierCommunity
	}
	return m.claims.Tier
}

func (m *Manager) granted(f Feature) bool {
	if m == nil || m.claims == nil {
		return false
	}
	for _, granted := range EffectiveTierFeatures(m.claims.Tier) {
		if granted == f {
			return true
		}
	}
	for _, granted := range m.claims.Features {
		if granted == f {
			return true
		}
	}
	return false
}

// Rights returns commercial use rights derived from the signed tier.
func (m *Manager) Rights() []Right {
	return TierRights(m.Tier())
}

// Mode returns f's effective posture.
func (m *Manager) Mode(f Feature) Mode {
	if !m.granted(f) {
		return ModeOff
	}
	if m.State() == StateReadOnly {
		return ModeReadOnly
	}
	return ModeEnabled
}

// Has reports whether f is licensed at all. Read-only still counts as present
// so attach seams can construct read paths for expired licenses.
func (m *Manager) Has(f Feature) bool {
	return m.Mode(f) != ModeOff
}

// TenantBand returns the licensed tenant count, where zero means unlimited or
// not applicable.
func (m *Manager) TenantBand() int {
	if m == nil || m.claims == nil {
		return 0
	}
	return m.claims.TenantBand
}

// ManagedCustomerBand returns the contracted number of managed customers. A
// Provider normally serves those customers as tenants in one shared control
// plane, but the commercial band does not change when dedicated deployments are
// used. Zero means the band is unlimited or governed by negotiated terms.
func (m *Manager) ManagedCustomerBand() int {
	if m.Tier() != TierProvider {
		return 0
	}
	return m.TenantBand()
}

// FeatureInfo is one Editions view row.
type FeatureInfo struct {
	Name     Feature `json:"name"`
	Tier     Tier    `json:"tier"`
	Licensed bool    `json:"licensed"`
	Mode     Mode    `json:"mode"`
}

// Info is the operator-visible Editions payload.
type Info struct {
	Tier                  Tier                       `json:"tier"`
	State                 State                      `json:"state"`
	Customer              string                     `json:"customer,omitempty"`
	LicenseID             string                     `json:"license_id,omitempty"`
	InstallID             string                     `json:"install_id,omitempty"`
	NotBefore             *time.Time                 `json:"not_before,omitempty"`
	NotYetValid           bool                       `json:"not_yet_valid,omitempty"`
	ExpiresAt             *time.Time                 `json:"expires_at,omitempty"`
	ReadOnlyAt            *time.Time                 `json:"read_only_at,omitempty"`
	TenantBand            int                        `json:"tenant_band,omitempty"`
	ManagedCustomerBand   int                        `json:"managed_customer_band,omitempty"`
	Rights                []Right                    `json:"rights"`
	Features              []FeatureInfo              `json:"features"`
	DeploymentEntitlement *DeploymentEntitlementInfo `json:"deployment_entitlement,omitempty"`
}

// DeploymentEntitlementInfo is the effective, safe-to-serve result of matching
// runtime configuration to the signed deployment bundle.
type DeploymentEntitlementInfo struct {
	DeploymentID                       string      `json:"deployment_id,omitempty"`
	Environment                        Environment `json:"environment"`
	ProductionUnitsConsumed            int         `json:"production_units_consumed"`
	BundledNonProductionDeployments    int         `json:"bundled_non_production_deployments"`
	RegisteredNonProductionDeployments int         `json:"registered_non_production_deployments"`
	NonProductionSlotsRemaining        int         `json:"non_production_slots_remaining"`
}

// Info renders the current license truth.
func (m *Manager) Info() Info {
	info := Info{Tier: m.Tier(), State: m.State(), Rights: m.Rights(), Features: []FeatureInfo{}}
	if m != nil {
		info.InstallID = m.installID
	}
	if m != nil && m.claims != nil {
		info.Customer = m.claims.Customer
		info.LicenseID = m.claims.ID
		exp := m.claims.ExpiresAt
		ro := exp.Add(GracePeriod)
		notBefore := m.claims.IssuedAt
		info.NotBefore = &notBefore
		info.NotYetValid = m.NotYetValid()
		info.ExpiresAt = &exp
		info.ReadOnlyAt = &ro
		info.TenantBand = m.claims.TenantBand
		info.ManagedCustomerBand = m.ManagedCustomerBand()
		if m.deployment != nil {
			posture := &DeploymentEntitlementInfo{
				DeploymentID: m.deployment.ID,
				Environment:  m.deployment.Environment,
			}
			if m.deployment.Environment == EnvironmentProduction {
				posture.ProductionUnitsConsumed = 1
			}
			if m.claims.DeploymentEntitlement != nil {
				posture.BundledNonProductionDeployments = BundledNonProductionDeployments
				posture.RegisteredNonProductionDeployments = len(m.claims.DeploymentEntitlement.NonProductionDeploymentIDs)
				posture.NonProductionSlotsRemaining = m.claims.DeploymentEntitlement.NonProductionAllowance - posture.RegisteredNonProductionDeployments
			}
			info.DeploymentEntitlement = posture
		}
	}
	for _, f := range AllFeatures() {
		info.Features = append(info.Features, FeatureInfo{
			Name:     f,
			Tier:     FeatureTier(f),
			Licensed: m.granted(f),
			Mode:     m.Mode(f),
		})
	}
	return info
}
