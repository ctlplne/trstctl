// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/profile"
	"trstctl.com/trstctl/internal/store"
)

// ActiveRules reads every active certificate rule of the organization.
func ActiveRules(ctx context.Context, st *store.Store, tenantID string) ([]profile.CertificateProfile, error) {
	records, err := st.ListProfiles(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	rules := make([]profile.CertificateProfile, len(records))
	for i, record := range records {
		if err := json.Unmarshal(record.Spec, &rules[i]); err != nil {
			return nil, fmt.Errorf("orchestrator: decode rule %s: %w", record.Name, err)
		}
		rules[i].Name = record.Name
	}
	return rules, nil
}

// JudgeCertificateNames asks the rules that protect names about one request. Every way to a
// certificate asks here before it signs.
func JudgeCertificateNames(ctx context.Context, st *store.Store, tenantID string, ask profile.NameAsk) (profile.NameVerdict, error) {
	rules, err := ActiveRules(ctx, st, tenantID)
	if err != nil {
		return profile.NameVerdict{}, err
	}
	return profile.JudgeNames(rules, ask, time.Now()), nil
}

// RetainedIdentityProfile is the rule that the identity's first certificate was issued under.
func (o *Orchestrator) RetainedIdentityProfile(ctx context.Context, tenantID, identityID string) (string, error) {
	return o.retainedIdentityProfile(ctx, tenantID, identityID)
}

// scopeNewApproval writes into a rule that asks for approval what the approval protects. A
// new rule, or one that starts to ask, protects its names when it says which they are. A rule
// that asked before keeps what it did, so that no automation stops at its next renewal.
func (o *Orchestrator) scopeNewApproval(ctx context.Context, tenantID, name string, rule profile.CertificateProfile, spec json.RawMessage) (json.RawMessage, error) {
	if !rule.RequiresApproval || rule.ApprovalCovers != "" {
		return spec, nil
	}
	covers := profile.ApprovalCoversRule
	if rule.LimitsNames() {
		covers = profile.ApprovalCoversNames
	}
	active, err := o.store.GetActiveProfile(ctx, tenantID, name)
	switch {
	case store.IsNotFound(err):
	case err != nil:
		return nil, err
	default:
		var before profile.CertificateProfile
		if err := json.Unmarshal(active.Spec, &before); err != nil {
			return nil, fmt.Errorf("orchestrator: decode rule %s: %w", name, err)
		}
		if before.RequiresApproval {
			covers = before.ApprovalCovers
		}
	}
	if covers == "" {
		return spec, nil
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(spec, &fields); err != nil {
		return nil, fmt.Errorf("orchestrator: decode the rule: %w", err)
	}
	fields["approval_covers"], _ = json.Marshal(covers)
	return json.Marshal(fields)
}

// issuanceRequestNames are the names that a request for a certificate asks for: those of its
// certificate request, else the one it was opened for.
func (o *Orchestrator) issuanceRequestNames(request store.IssuanceRequest) []string {
	if strings.TrimSpace(request.CSRPEM) != "" {
		if _, info, err := o.inspectIssuanceRequestCSR(request.CSRPEM); err == nil {
			if names := slices.Concat(info.DNSNames, info.IPAddresses, info.EmailAddresses, info.URIs); len(names) > 0 {
				return names
			}
		}
	}
	return []string{request.Subject}
}
