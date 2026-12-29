// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/profile"
	"trstctl.com/trstctl/internal/store"
)

// acmeOperatorPlan joins every server-owned prerequisite an operator otherwise
// has to infer from unrelated screens. It is deliberately a read: no probe is
// sent, no account/order is created, and no activation is performed here.
func (s *Server) acmeOperatorPlan(ctx context.Context, tenantID string) (api.ACMEOperatorPlan, error) {
	plan := api.ACMEOperatorPlan{
		DirectoryPath:          "/directory",
		ChallengeMethods:       []string{"http-01", "dns-01", "tls-alpn-01"},
		IssuingProfileAuthMode: string(profile.ACMEAuthModePublicTrust),
		ActivationMode:         "startup_configuration",
		Blockers:               []string{},
		Warnings:               []string{},
		RecoverySteps:          []string{},
		PreviewWrites:          []string{},
		PreviewExternalEffects: []string{},
		GeneratedAt:            time.Now().UTC(),
	}

	sp := s.protocols
	if sp == nil || sp.acme == nil || sp.acmeTenant == "" || sp.acmeTenant != tenantID {
		plan.Blockers = append(plan.Blockers, "ACME is not served for this tenant. Bind and enable the ACME protocol in startup configuration, then restart the control plane.")
		plan.RecoverySteps = append(plan.RecoverySteps, "Check the ACME enable flag, tenant binding, issuing signer, and startup logs; correct configuration and restart.")
		plan.NextAction = api.ACMEOperatorAction{
			Kind: "repair_startup_configuration", Label: "Repair ACME startup configuration",
			Detail: "ACME is config-managed here. The console cannot silently open a public enrollment endpoint.",
		}
		return plan, nil
	}
	plan.TenantBound = true
	plan.IssuingProfile = s.defaultProfile
	plan.PrivateNetworkValidation = sp.acmePrivateValidation
	if !sp.acmePrivateValidation {
		plan.Warnings = append(plan.Warnings, "HTTP-01 and TLS-ALPN-01 connect to public addresses only, so names on a private network fail those checks. For a private network, list its ranges in protocols.acme_validation.private_cidrs and restart the control plane.")
	}
	plan.Served = sp.activation == nil || sp.activation.Active()
	activities, err := sp.acme.DomainValidationActivitiesContext(ctx, 12)
	if err != nil {
		return api.ACMEOperatorPlan{}, err
	}
	for _, activity := range activities {
		plan.ValidationActivity = append(plan.ValidationActivity, api.ACMEDomainValidationActivity{
			OrderID: activity.OrderID, Domain: activity.Domain,
			OrderStatus: activity.OrderStatus, AuthorizationStatus: activity.AuthorizationStatus,
			ChallengeMethods: append([]string(nil), activity.ChallengeMethods...),
			ValidatedMethod:  activity.ValidatedMethod, ValidationSkipped: activity.ValidationSkipped,
			CreatedAt: activity.CreatedAt,
		})
	}

	if sp.activation != nil {
		plan.ActivationMode = "eval_profile_event"
		plan.ActivationAvailable = true
		plan.ActivationRequired = !sp.activation.Active()
		if plan.ActivationRequired {
			plan.Blockers = append(plan.Blockers, "The evaluation protocol profile is assembled but not active for this tenant.")
			plan.RecoverySteps = append(plan.RecoverySteps, "Retry the tenant-bound activation action. Reusing the same idempotency key returns the original result instead of activating twice.")
		}
	}

	posture, err := s.acmeEABPosture(ctx, tenantID)
	if err != nil {
		return api.ACMEOperatorPlan{}, err
	}
	plan.EABRequired = posture.Required
	plan.EABConfigured = len(posture.Items)
	activeDefaultPin := false
	var pinned []string
	for _, credential := range posture.Items {
		if credential.State == "active" {
			plan.EABActive++
			activeDefaultPin = activeDefaultPin || credential.Profile == plan.IssuingProfile
			if credential.Profile != "" && credential.Profile != plan.IssuingProfile && !slices.Contains(pinned, credential.Profile) {
				pinned = append(pinned, credential.Profile)
			}
		}
	}
	if plan.EABRequired && plan.EABActive == 0 {
		plan.Blockers = append(plan.Blockers, "External Account Binding is required, but no credential can admit a new ACME account.")
		plan.RecoverySteps = append(plan.RecoverySteps, "Re-enable an operator-disabled EAB credential, or add a valid replacement credential through startup configuration. Existing certificates are not revoked by this repair.")
	} else if plan.EABRequired && plan.EABActive < plan.EABConfigured {
		plan.Warnings = append(plan.Warnings, "At least one EAB credential is disabled, expired, or exhausted. Active credentials can still admit scoped accounts.")
	}

	if s.store != nil {
		configs, err := s.store.ListACMEDNS01ProviderConfigs(ctx, tenantID)
		if err != nil {
			return api.ACMEOperatorPlan{}, err
		}
		plan.DNS01ProviderConfigs = len(configs)
	}
	if plan.DNS01ProviderConfigs == 0 {
		plan.Warnings = append(plan.Warnings, "No automated DNS-01 provider is configured. HTTP-01 and TLS-ALPN-01 remain available; wildcard certificates need DNS-01.")
		plan.RecoverySteps = append(plan.RecoverySteps, "For wildcard or private DNS names, add a least-privilege DNS-01 provider reference and run its preflight before retrying the ACME client.")
	}

	before := len(plan.Blockers)
	own := plan
	if err := s.acmeOperatorProfile(ctx, tenantID, "", &plan); err != nil {
		return api.ACMEOperatorPlan{}, err
	}
	// An account whose credential is pinned to a rule issues under that rule, whatever the
	// default rule allows.
	for _, name := range pinned {
		if len(plan.Blockers) == before {
			break
		}
		other := own
		other.Blockers, other.Warnings = slices.Clip(own.Blockers), slices.Clip(own.Warnings)
		other.RecoverySteps, other.IssuingProfile = slices.Clip(own.RecoverySteps), name
		if err := s.acmeOperatorProfile(ctx, tenantID, name, &other); err != nil {
			return api.ACMEOperatorPlan{}, err
		}
		if len(other.Blockers) == before {
			other.Warnings = append(other.Warnings, "The default certificate rule does not serve ACME. Clients issue under "+name+" when they register with an External Account Binding credential that is pinned to it.")
			plan, activeDefaultPin = other, true
		}
	}
	if plan.IssuingProfileAuthMode == string(profile.ACMEAuthModeTrustAuthenticated) &&
		plan.EABRequired && plan.EABActive > 0 && !activeDefaultPin {
		plan.Blockers = append(plan.Blockers, "The internal-trust default requires an active External Account Binding credential pinned to the default issuing profile.")
		plan.RecoverySteps = append(plan.RecoverySteps, "Set the active EAB credential's profile pin to the default issuing profile and reload this plan.")
	}

	plan.Ready = plan.Served && plan.TenantBound && plan.IssuingProfileReady &&
		(!plan.EABRequired || plan.EABActive > 0) && len(plan.Blockers) == 0
	switch {
	case plan.ActivationRequired:
		plan.NextAction = api.ACMEOperatorAction{
			Kind: "activate_eval_profile", Label: "Activate evaluation protocols",
			Detail: "This records one tenant-bound event, then opens the already-assembled protocol gate.",
			Method: "POST", Path: "/api/v1/setup/protocols/activate",
		}
	case plan.Ready:
		detail := "Point a stock ACME client at this directory. Account, order, challenge, issuance, renewal, and revocation remain protocol operations."
		if plan.IssuingProfileAuthMode == string(profile.ACMEAuthModeTrustAuthenticated) {
			detail = "Register the client with a scoped EAB credential pinned to the issuing profile. This grant allows the account to skip domain challenges for ordinary names. Wildcards require explicit permission and DNS proof."
		}
		plan.NextAction = api.ACMEOperatorAction{
			Kind: "connect_acme_client", Label: "Connect an ACME client",
			Detail: detail,
			Method: "GET", Path: plan.DirectoryPath,
		}
	default:
		plan.NextAction = api.ACMEOperatorAction{
			Kind: "repair_prerequisites", Label: "Repair the blocked prerequisites",
			Detail: "Resolve every named blocker, then load this effect-free plan again before connecting a client.",
		}
	}
	plan.RecoverySteps = append(plan.RecoverySteps,
		"After a client failure, use Enrollment diagnostics to see the refused step and its safe retry guidance; do not weaken validation to make the order pass.")
	return plan, nil
}

// acmeOperatorProfile resolves the active issuing profile, the named one or without a
// name the default, and puts its authentication and lifetime prerequisites into the
// read-only operator plan.
func (s *Server) acmeOperatorProfile(ctx context.Context, tenantID, name string, plan *api.ACMEOperatorPlan) error {
	plan.IssuingProfileReady = false
	if s.store == nil {
		plan.Blockers = append(plan.Blockers, "The named issuing profile cannot be checked because the profile store is unavailable.")
		return nil
	}
	var rec store.ProfileRecord
	var err error
	switch {
	case name != "":
		rec, err = s.store.GetActiveProfile(ctx, tenantID, name)
	case s.defaultProfile == "":
		rec, err = unboundProtocolProfile(ctx, s.store, tenantID, "acme")
		if errors.Is(err, errProtocolProfileBinding) {
			plan.Blockers = append(plan.Blockers, "The active tenant profiles require an explicit ACME issuing profile.")
			plan.RecoverySteps = append(plan.RecoverySteps, "Set ca.default_profile to an active profile that permits ACME, restart the control plane, and check this plan again.")
			return nil
		}
		if err != nil {
			return err
		}
		if rec.Name == "" {
			plan.IssuingProfileReady = true
			return nil
		}
		plan.IssuingProfile = rec.Name
	default:
		rec, err = s.store.GetActiveProfile(ctx, tenantID, s.defaultProfile)
	}
	if err != nil {
		if !store.IsNotFound(err) {
			return err
		}
		plan.Blockers = append(plan.Blockers, "The configured default issuing profile is not active for this tenant.")
		plan.RecoverySteps = append(plan.RecoverySteps, "Create or reactivate the named issuing profile, then retry the same ACME order. The responder fails closed while the profile is missing.")
		return nil
	}
	var spec profile.CertificateProfile
	if err := json.Unmarshal(rec.Spec, &spec); err != nil {
		return fmt.Errorf("decode issuing profile %q: %w", rec.Name, err)
	}
	if len(spec.AllowedProtocols) > 0 && !slices.Contains(spec.AllowedProtocols, "acme") {
		plan.Blockers = append(plan.Blockers, "The active certificate profile does not permit ACME enrollment.")
		plan.RecoverySteps = append(plan.RecoverySteps, "Choose an active profile that permits ACME in ca.default_profile and restart the control plane.")
		return nil
	}
	if spec.RequiresApproval {
		plan.Blockers = append(plan.Blockers, "The active profile requires human approval for each certificate. An ACME order cannot supply that decision.")
		plan.RecoverySteps = append(plan.RecoverySteps, "Submit this certificate through the approval workflow. Keep the profile's approval requirement enabled.")
		return nil
	}
	mode, err := profile.NormalizeACMEAuthMode(spec.ACMEAuthMode)
	if err != nil {
		plan.Blockers = append(plan.Blockers, "The active ACME issuing profile has an unsupported authentication mode.")
		plan.RecoverySteps = append(plan.RecoverySteps, "Correct the profile's acme_auth_mode and select a reviewed active version before retrying.")
	} else {
		plan.IssuingProfileAuthMode = string(mode)
		if mode == profile.ACMEAuthModeTrustAuthenticated {
			plan.ChallengeMethods = []string{}
			if spec.AllowWildcards {
				plan.ChallengeMethods = []string{"dns-01"}
				plan.Warnings = append(plan.Warnings, "Wildcard orders still require DNS proof. Check the managed zone policy before requesting one.")
			}
			if !plan.EABRequired {
				plan.Blockers = append(plan.Blockers, "Internal-trust ACME issuance requires mandatory External Account Binding; a self-created ACME account key is insufficient authorization.")
				plan.RecoverySteps = append(plan.RecoverySteps, "Configure protocols.acme_eab.required with scoped, file-backed credentials, then restart and retry with an EAB-bound account.")
			}
		}
	}
	maximum := time.Duration(spec.MaxValidity)
	if maximum > 0 && maximum <= crypto.IssuanceBackdateSkew() {
		plan.Blockers = append(plan.Blockers, fmt.Sprintf("The issuing profile's maximum validity %s leaves no usable lifetime after the %s NotBefore backdate.", maximum, crypto.IssuanceBackdateSkew()))
		plan.RecoverySteps = append(plan.RecoverySteps, "Choose an issuing profile whose maximum validity includes the clock-skew backdate and leaves enough time for deployment and automatic renewal. Then retry enrollment.")
	} else {
		plan.IssuingProfileReady = true
	}
	return nil
}
