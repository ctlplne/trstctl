// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/policy"
	"trstctl.com/trstctl/internal/store"
)

// policyInputCompleter puts what the store knows about a certificate request into the input of
// an issue, deploy or revoke decision. The subject of such a decision is the identity or the
// certificate; what the caller put on the context wins, because it is what is being asked for.
// A record that cannot be read denies the decision: a rule must not pass for want of a fact.
func policyInputCompleter(st *store.Store, orch *orchestrator.Orchestrator, defaultProfile string) policy.InputCompleter {
	return func(ctx context.Context, in *policy.Input) error {
		if in.Action != policy.ActionIssue && in.Action != policy.ActionDeploy && in.Action != policy.ActionRevoke {
			return nil
		}
		facts := policy.RequestFrom(ctx)
		if _, err := uuid.Parse(in.Subject); err == nil {
			identity, err := st.GetIdentity(ctx, in.TenantID, in.Subject)
			switch {
			case err == nil:
				if err := addIdentityFacts(ctx, st, orch, identity, defaultProfile, &facts); err != nil {
					return err
				}
			case store.IsNotFound(err):
				if err := addCertificateFacts(ctx, st, in.TenantID, in.Subject, &facts); err != nil {
					return err
				}
			default:
				return fmt.Errorf("server: read the identity of a policy decision: %w", err)
			}
		}
		if facts.LifetimeHours == 0 && in.Action == policy.ActionIssue && in.Profile != "" {
			requirement, err := orch.ProfileApprovalRequirementByName(ctx, in.TenantID, in.Profile)
			if err != nil {
				return fmt.Errorf("server: read the lifetime of a policy decision: %w", err)
			}
			facts.LifetimeHours = wholeHours(time.Duration(requirement.EffectiveTTLSeconds) * time.Second)
		}
		if facts.Issuer != nil {
			if err := nameIssuer(ctx, st, in.TenantID, facts.Issuer); err != nil {
				return err
			}
		}
		in.Request = &facts
		return nil
	}
}

// identityRequestAttributes are the attributes of an identity that describe its certificate.
type identityRequestAttributes struct {
	CSR          string   `json:"subject_csr_pem"`
	Connector    string   `json:"connector"`
	Target       string   `json:"target"`
	TargetID     string   `json:"deployment_target_id"`
	IssuerSource string   `json:"issuing_authority_source"`
	IssuerID     string   `json:"issuing_authority_id"`
	Tags         []string `json:"tags"`
}

func addIdentityFacts(ctx context.Context, st *store.Store, orch *orchestrator.Orchestrator, identity store.Identity, defaultProfile string, facts *policy.RequestFacts) error {
	var attrs identityRequestAttributes
	if len(identity.Attributes) > 0 {
		// An attribute of another shape is one this input does not describe.
		_ = json.Unmarshal(identity.Attributes, &attrs)
	}
	if facts.Key == nil && strings.TrimSpace(attrs.CSR) != "" {
		if block, _ := pem.Decode([]byte(attrs.CSR)); block != nil {
			if info, err := crypto.InspectCSR(block.Bytes); err == nil {
				facts.SetCSR(info)
			}
		}
	}
	if facts.Key == nil && identity.Kind == store.KindX509Certificate {
		// Without a CSR the certificate is for the identity's name, with an ECDSA P-256 key.
		facts.CommonName, facts.DNSNames = identity.Name, []string{identity.Name}
		facts.Key = &policy.KeyFacts{Algorithm: "ECDSA", Bits: 256}
		for _, host := range orchestrator.KubernetesTLSHosts(identity.Attributes) {
			if !slices.Contains(facts.DNSNames, host) {
				facts.DNSNames = append(facts.DNSNames, host)
			}
		}
	}
	if facts.Tags == nil {
		facts.Tags = attrs.Tags
	}
	if connector, target := strings.TrimSpace(attrs.Connector), strings.TrimSpace(attrs.Target); facts.Destination == nil && connector+target+attrs.TargetID != "" {
		if attrs.TargetID != "" {
			if record, err := st.GetDeploymentTarget(ctx, identity.TenantID, attrs.TargetID); err == nil {
				connector, target = record.Type, record.Name
			} else if !store.IsNotFound(err) {
				return err
			}
		}
		facts.Destination = &policy.DestinationFacts{Connector: connector, Target: target}
	}
	if facts.LifetimeHours == 0 && identity.Kind == store.KindX509Certificate {
		name, err := orch.IdentityProfileName(ctx, identity.TenantID, identity)
		if err != nil {
			return err
		}
		if name == "" {
			name = defaultProfile
		}
		requirement, err := orch.ProfileApprovalRequirementByName(ctx, identity.TenantID, name)
		if err != nil {
			return fmt.Errorf("server: read the lifetime of a policy decision: %w", err)
		}
		facts.LifetimeHours = wholeHours(time.Duration(requirement.EffectiveTTLSeconds) * time.Second)
	}
	if facts.Issuer == nil {
		source, id := strings.TrimSpace(attrs.IssuerSource), strings.TrimSpace(attrs.IssuerID)
		if source == "" {
			source, id = store.PlatformIssuerSource, store.PlatformIssuerID
		}
		facts.Issuer = &policy.IssuerFacts{Source: source, ID: id}
	}
	return addOwnerFacts(ctx, st, identity.TenantID, identity.OwnerID, facts)
}

// addCertificateFacts describes an inventory certificate, which a revocation names.
func addCertificateFacts(ctx context.Context, st *store.Store, tenantID, id string, facts *policy.RequestFacts) error {
	certificate, err := st.GetCertificate(ctx, tenantID, id)
	if store.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("server: read the certificate of a policy decision: %w", err)
	}
	if facts.CommonName == "" {
		facts.CommonName, facts.DNSNames = certificate.Subject, certificate.SANs
	}
	if facts.Key == nil && certificate.KeyAlgorithm != "" {
		facts.Key = &policy.KeyFacts{Algorithm: certificate.KeyAlgorithm, Bits: certificate.KeyBits}
	}
	if facts.Issuer == nil && certificate.Issuer != "" {
		facts.Issuer = &policy.IssuerFacts{Name: strings.TrimPrefix(certificate.Issuer, "CN=")}
	}
	if facts.LifetimeHours == 0 && certificate.NotBefore != nil && certificate.NotAfter != nil {
		facts.LifetimeHours = wholeHours(certificate.NotAfter.Sub(*certificate.NotBefore))
	}
	owner := ""
	if certificate.OwnerID != nil {
		owner = *certificate.OwnerID
	}
	return addOwnerFacts(ctx, st, tenantID, owner, facts)
}

func wholeHours(d time.Duration) int { return int((d + time.Hour - 1) / time.Hour) }

func nameIssuer(ctx context.Context, st *store.Store, tenantID string, issuer *policy.IssuerFacts) error {
	if issuer.Name != "" || issuer.Source != "private" {
		return nil
	}
	if _, err := uuid.Parse(issuer.ID); err != nil {
		return nil
	}
	authority, err := st.GetCAAuthority(ctx, tenantID, issuer.ID)
	if err != nil && !store.IsNotFound(err) {
		return fmt.Errorf("server: read the authority of a policy decision: %w", err)
	}
	issuer.Name = authority.CommonName
	return nil
}

func addOwnerFacts(ctx context.Context, st *store.Store, tenantID, ownerID string, facts *policy.RequestFacts) error {
	if ownerID == "" || facts.Owner.Named {
		return nil
	}
	owner, err := st.GetOwner(ctx, tenantID, ownerID)
	if store.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("server: read the owner of a policy decision: %w", err)
	}
	team := owner.BusinessUnit
	if owner.Kind == store.OwnerTeam {
		team = owner.Name
	}
	facts.Owner = policy.OwnerFacts{Named: true, ID: owner.ID, Name: owner.Name, Kind: string(owner.Kind), Team: team,
		Environment: owner.Environment, Service: owner.Service, ApplicationID: owner.ApplicationID, BusinessUnit: owner.BusinessUnit}
	return nil
}
