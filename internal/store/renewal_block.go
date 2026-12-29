// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"cmp"
	"context"
	"encoding/json"
	"strings"
)

// RenewalBlock says why nothing can carry out a renewal of an identity, and what
// to do about it. A zero value means nothing blocks it.
type RenewalBlock struct {
	Code   string
	Reason string
}

// Blocked reports whether the renewal cannot start.
func (b RenewalBlock) Blocked() bool { return b.Code != "" }

// Reasons for a RenewalBlock.
const (
	BlockDestinationOff     = "destination_switched_off"
	BlockDestinationRemoved = "destination_removed"
	BlockAgentRemoved       = "agent_removed"
	BlockAuthorityRetired   = "authority_retired"
	BlockRuleRetired        = "rule_retired"
	BlockKeyInHardware      = "key_in_hardware"
	BlockKeyStorageUnknown  = "key_storage_unknown"
)

// RenewalBlockFor reads what a renewal of the identity would need and returns the
// first thing that is no longer there. An identity's owner record cannot go while
// the identity names it, so it is not asked about. externalAvailable answers for
// the external CA registry and may be nil where there is none to ask.
func (s *Store) RenewalBlockFor(ctx context.Context, tenantID string, identity Identity,
	externalAvailable func(context.Context, string, string) (bool, error)) (RenewalBlock, error) {
	var none RenewalBlock
	var attrs struct {
		TargetID string `json:"deployment_target_id"`
		Source   string `json:"issuing_authority_source"`
		Issuer   string `json:"issuing_authority_id"`
		Profile  string `json:"profile_name"`
		// The object the certificate was bound to, as its work names it.
		Route string `json:"deployment_route"`
		Bound string `json:"target"`
	}
	if identity.Kind != KindX509Certificate || len(identity.Attributes) == 0 || json.Unmarshal(identity.Attributes, &attrs) != nil {
		return none, nil
	}
	if attrs.TargetID != "" {
		target, err := s.GetDeploymentTarget(ctx, tenantID, attrs.TargetID)
		switch {
		case IsNotFound(err):
			return RenewalBlock{BlockDestinationRemoved, "the destination of this site was removed, so a new certificate could not be delivered. " +
				"Bind the site to another destination, or retire the identity"}, nil
		case err != nil:
			return none, err
		case !target.Enabled:
			return RenewalBlock{BlockDestinationOff, "the destination " + target.Name + " is switched off, so a new certificate could not be delivered. " +
				"Switch the destination on, or bind the site to another one"}, nil
		}
		if block, err := s.agentBlock(ctx, tenantID, target); err != nil || block.Blocked() {
			return block, err
		}
		bound := cmp.Or(strings.TrimSpace(attrs.Route), strings.TrimSpace(attrs.Bound), target.Name)
		if block, err := s.keyStorageBlock(ctx, tenantID, target, bound); err != nil || block.Blocked() {
			return block, err
		}
	}
	retired := RenewalBlock{BlockAuthorityRetired, "the CA that issues for this site is retired, so no new certificate can be signed. " +
		"Move the site to an active CA"}
	switch attrs.Source {
	case "private":
		authority, err := s.GetCAAuthority(ctx, tenantID, attrs.Issuer)
		if IsNotFound(err) || (err == nil && authority.Status != "active") {
			return retired, nil
		}
		if err != nil {
			return none, err
		}
	case "external":
		if externalAvailable != nil {
			available, err := externalAvailable(ctx, tenantID, attrs.Issuer)
			if err != nil {
				return none, err
			}
			if !available {
				return retired, nil
			}
		}
	}
	if name := strings.TrimSpace(attrs.Profile); name != "" {
		if _, err := s.GetActiveProfile(ctx, tenantID, name); IsNotFound(err) {
			return RenewalBlock{BlockRuleRetired, "the certificate rule " + name + " is retired, so no new certificate can be requested under it. " +
				"Activate the rule again, or give the site another rule"}, nil
		} else if err != nil {
			return none, err
		}
	}
	return none, nil
}

func (s *Store) agentBlock(ctx context.Context, tenantID string, target DeploymentTarget) (RenewalBlock, error) {
	var assignment struct {
		Executor string `json:"executor"`
		AgentID  string `json:"required_agent_id"`
	}
	if json.Unmarshal(target.Config, &assignment) != nil || !strings.EqualFold(assignment.Executor, "agent") || assignment.AgentID == "" {
		return RenewalBlock{}, nil
	}
	agent, err := s.GetAgent(ctx, tenantID, assignment.AgentID)
	if IsNotFound(err) || (err == nil && agent.Status == "offboarded") {
		return RenewalBlock{BlockAgentRemoved, "the agent that installs on " + target.Name + " was removed, so nothing can carry out a renewal. " +
			"Enroll an agent on that host and assign the destination to it"}, nil
	}
	return RenewalBlock{}, err
}
