// SPDX-License-Identifier: BUSL-1.1

package pqcmigration

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/profile"
	"trstctl.com/trstctl/internal/store"
)

type certificateExecutionBinding struct {
	Identity     store.Identity
	Target       store.DeploymentTarget
	AgentID      string
	IssuerSource string
	IssuerID     string
	Issuance     store.OperationApprovalIssuanceBinding
	// RequiresApproval marks a reissue whose profile demands a distinct
	// issuance approval, or whose name a rule protects; the start then runs
	// under an exact approval (A40). ProtectedBy says which rule and name.
	RequiresApproval bool
	ProtectedBy      string
}

// A CBOM observation alone is not authority to issue a certificate or mutate
// a listener. The enrolled host later rechecks the public predecessor against
// its own files and TLS handshake before it generates a replacement key.
func (s *pqcMigrationService) preflightPQCReissues(ctx context.Context, tenantID string, plan Plan) (map[string]certificateExecutionBinding, error) {
	out := make(map[string]certificateExecutionBinding, len(plan.Reissues))
	for _, reissue := range plan.Reissues {
		identity, err := s.store.GetIdentity(ctx, tenantID, reissue.IdentityID)
		if err != nil {
			return nil, err
		}
		if identity.Kind != store.KindX509Certificate || identity.Status != "requested" {
			return nil, api.ErrStatus(http.StatusConflict, "PQC certificate migration requires a requested X.509 identity that has not issued a certificate")
		}
		var attrs struct {
			TargetID     string `json:"deployment_target_id"`
			ProfileName  string `json:"profile_name"`
			Algorithm    string `json:"subject_key_algorithm"`
			IssuerSource string `json:"issuing_authority_source"`
			IssuerID     string `json:"issuing_authority_id"`
		}
		if err := json.Unmarshal(identity.Attributes, &attrs); err != nil {
			return nil, api.ErrStatus(http.StatusConflict, "PQC identity attributes are not readable")
		}
		if attrs.TargetID != reissue.TargetID || attrs.Algorithm != reissue.TargetAlgorithm ||
			strings.TrimSpace(attrs.ProfileName) == "" || strings.TrimSpace(identity.Name) == "" ||
			attrs.IssuerSource == "" || attrs.IssuerID == "" {
			return nil, api.ErrStatus(http.StatusConflict, "PQC identity must pin its bound target, the run's "+reissue.TargetAlgorithm+" subject key, active profile, and exact issuing authority")
		}
		if attrs.IssuerSource != "platform" && attrs.IssuerSource != "private" {
			return nil, api.ErrStatus(http.StatusConflict, "PQC host certificate migration requires a signer-backed platform or managed private CA")
		}
		if attrs.IssuerSource == "platform" && attrs.IssuerID != "trstctl-issuing-ca" {
			return nil, api.ErrStatus(http.StatusConflict, "PQC platform CA identity does not match the served issuing CA")
		}
		target, err := s.store.GetDeploymentTarget(ctx, tenantID, reissue.TargetID)
		if err != nil {
			return nil, err
		}
		if !target.Enabled || !relay.SupportsPQCCertificatePredecessor(target.Type) {
			return nil, api.ErrStatus(http.StatusConflict, "PQC certificate target must be an enabled host connector with an exact certificate/key predecessor reader")
		}
		var config struct {
			Executor         string `json:"executor"`
			VerifyAddress    string `json:"verify_address"`
			VerifyServerName string `json:"verify_server_name"`
		}
		if err := json.Unmarshal(target.Config, &config); err != nil || config.Executor != "agent" ||
			!relay.HostPredecessorLayoutComplete(target.Type, target.Config) || config.VerifyAddress != reissue.Asset.Location ||
			config.VerifyServerName != identity.Name {
			return nil, api.ErrStatus(http.StatusConflict, "PQC certificate target must route to its host agent, name its exact certificate/key files, and verify the observed listener with the identity DNS name")
		}
		agentID, err := s.store.ValidateHostTargetAssignment(ctx, tenantID, target.Type, target.Config)
		if err != nil {
			return nil, api.ErrWithStatus(http.StatusConflict, err)
		}
		if agentID == "" {
			return nil, api.ErrStatus(http.StatusConflict, "PQC certificate target has no enrolled host agent")
		}
		if err := s.requireHostTLSProbeForMLDSA(ctx, tenantID, agentID, reissue.TargetAlgorithm, identity.Name); err != nil {
			return nil, err
		}
		if hostAgent, err := s.store.GetAgent(ctx, tenantID, agentID); err == nil {
			if err := api.RequireHostAgentProfileUsable(hostAgent, "PQC host migration of "+identity.Name); err != nil {
				return nil, err
			}
		}
		if _, err := s.store.GetOwner(ctx, tenantID, identity.OwnerID); err != nil {
			return nil, err
		}
		// The identity serving the asset's leaf on this target is what the
		// replacement succeeds (B5-2): the documented flow binds a requested
		// ML-DSA identity beside the deployed classical one, so that predecessor
		// and its same-target ancestors must not count as competing writers.
		predecessorID, err := s.store.IdentityHoldingCertificateOnTarget(ctx, tenantID, target.ID, identity.ID, reissue.Asset.CertificateFingerprint)
		if err != nil {
			return nil, err
		}
		conflicts, err := s.store.ConflictingTargetBindings(ctx, tenantID, target.ID, identity.ID, predecessorID, true)
		if err != nil {
			return nil, err
		}
		if len(conflicts) != 0 {
			return nil, api.ErrStatus(http.StatusConflict, "PQC certificate target is already bound to another active identity")
		}
		rec, err := s.store.GetActiveProfile(ctx, tenantID, attrs.ProfileName)
		if err != nil {
			if store.IsNotFound(err) {
				return nil, api.ErrStatus(http.StatusConflict, "PQC identity's selected certificate profile is not active")
			}
			return nil, err
		}
		var selected profile.CertificateProfile
		if err := json.Unmarshal(rec.Spec, &selected); err != nil {
			return nil, fmt.Errorf("pqcmigration: decode active profile %q v%d: %w", rec.Name, rec.Version, err)
		}
		selected.Name, selected.Version = rec.Name, rec.Version
		if err := validatePQCReissueProfile(selected, reissue.Asset, identity.Name, reissue.Protocol, reissue.TargetAlgorithm); err != nil {
			return nil, api.ErrStatus(http.StatusConflict, fmt.Sprintf("PQC reissue for asset %s cannot start under profile %s: %v", reissue.Asset.ID, rec.Name, err))
		}
		// A move to another key is a new certificate and no renewal of the same one.
		requester, err := api.AuthenticatedPrincipalSubject(ctx)
		if err != nil {
			return nil, err
		}
		verdict, err := orchestrator.JudgeCertificateNames(ctx, s.store, tenantID,
			profile.NameAsk{Names: profile.AskedFromNames(identity.Name), Rule: rec.Name, By: requester})
		if err != nil {
			return nil, err
		}
		lifetime := selected.LifetimeFor(0)
		out[reissue.Asset.ID] = certificateExecutionBinding{
			Identity: identity, Target: target, AgentID: agentID,
			IssuerSource: attrs.IssuerSource, IssuerID: attrs.IssuerID,
			RequiresApproval: verdict.RequiresApproval(selected.RequiresApproval), ProtectedBy: verdict.Reason(),
			Issuance: store.OperationApprovalIssuanceBinding{
				ProfileName: rec.Name, ProfileID: rec.ID, ProfileVersion: rec.Version,
				ProfileSpecDigest:   store.ProfileSpecDigest(rec.Spec),
				RequestedTTLSeconds: int64(lifetime.Requested / time.Second),
				EffectiveTTLSeconds: int64(lifetime.Effective / time.Second),
			},
		}
	}
	return out, nil
}

func validatePQCReissueProfile(selected profile.CertificateProfile, asset Asset, dnsName, protocol, algorithm string) error {
	if protocol != ProtocolHostCSR || asset.CertificateFingerprint == "" {
		return fmt.Errorf("selected certificate requires host-csr and an observed leaf fingerprint")
	}
	return selected.Validate(profile.Request{
		KeyAlgorithm: algorithm, RequestedEKUs: selected.AllowedEKUs,
		TTL: selected.LifetimeFor(0).Effective, DNSNames: []string{dnsName}, Protocol: "api",
	})
}

// requireHostTLSProbeForMLDSA refuses an ML-DSA host migration whose bound host agent
// reports, in its executor census, that it cannot check a served ML-DSA certificate (B6-1):
// an earlier version without tls_probe_openssl in its exec profile. It would refuse every
// attempt on arrival, and the run would end "attempts exhausted" after fifteen of them. An
// agent that has reported no census (an older build still) is not refused here; its own
// refusal carries the cause into the finding.
func (s *pqcMigrationService) requireHostTLSProbeForMLDSA(ctx context.Context, tenantID, agentID, algorithm, identityName string) error {
	if !IsMLDSATarget(algorithm) {
		return nil
	}
	agent, err := s.store.GetAgent(ctx, tenantID, agentID)
	if err != nil {
		return err
	}
	if agent.ExecutorsReportedAt == nil || len(agent.Executors) == 0 {
		return nil
	}
	var census struct {
		HostTLSProbe bool `json:"host_tls_probe"`
	}
	if json.Unmarshal(agent.Executors, &census) != nil || census.HostTLSProbe {
		return nil
	}
	return api.ErrStatus(http.StatusConflict, fmt.Sprintf(
		"PQC host migration of %s to %s: host agent %s reports that it cannot check such a certificate. Install the present version of the agent on that host; an older version needs tls_probe_openssl in its host execution profile. Restart it before starting",
		identityName, algorithm, agent.Name))
}
