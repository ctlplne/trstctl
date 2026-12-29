// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"fmt"
	"strings"

	"trstctl.com/trstctl/internal/config"
)

// policySecretsAndMachineAuthSummary lists the approval policy, the secrets
// and the machine-login settings that are on, so an operator can check them
// before a restart. A setting that is off or unset is left out. It names files
// and counts, never a key, a token or the content of a key set.
func policySecretsAndMachineAuthSummary(cfg *config.Config) string {
	var b strings.Builder
	policy := cfg.CA.Policy
	if policy.Enabled {
		b.WriteString("ca.policy.enabled: true\n")
		if policy.Module != "" {
			b.WriteString("ca.policy.module: set\n")
		}
		fmt.Fprintf(&b, "ca.policy.require_approval: %t\n", policy.RequireApproval)
		if policy.RequireApproval {
			fmt.Fprintf(&b, "ca.policy.required_approvals: %d (distinct approvers besides the requester; the same count decides a change of a secret)\n", cfg.CA.EffectiveRequiredApprovals())
		}
	}
	s := cfg.Secrets
	for _, line := range []struct {
		name, value string
	}{
		{"secrets.gitleaks_bin", s.GitleaksBin},
		{"secrets.deleted_retention", s.DeletedRetention},
		{"secrets.rotation_scheduler_interval", s.RotationSchedulerInterval},
	} {
		if line.value != "" {
			fmt.Fprintf(&b, "%s: %s\n", line.name, line.value)
		}
	}
	if s.RotationSchedulerEnabled != nil {
		fmt.Fprintf(&b, "secrets.rotation_scheduler_enabled: %t\n", *s.RotationSchedulerEnabled)
	}
	if len(s.ScanRoots) > 0 {
		fmt.Fprintf(&b, "secrets.scan_roots: %s\n", strings.Join(s.ScanRoots, ","))
	}
	if len(s.DriftRoots) > 0 {
		fmt.Fprintf(&b, "secrets.drift_roots: %s\n", strings.Join(s.DriftRoots, ","))
	}
	if len(s.ScanWebhooks) > 0 {
		fmt.Fprintf(&b, "secrets.scan_webhooks: %d\n", len(s.ScanWebhooks))
	}
	if len(s.RepositoryClonePrivateCIDRs) > 0 {
		fmt.Fprintf(&b, "secrets.repository_clone_private_cidrs: %s\n", strings.Join(s.RepositoryClonePrivateCIDRs, ","))
	}
	if len(s.TenantKeyDomainTenants) > 0 {
		fmt.Fprintf(&b, "secrets.tenant_key_domain_tenants: %d\n", len(s.TenantKeyDomainTenants))
	}
	if len(s.MachineAuth) > 0 {
		fmt.Fprintf(&b, "machine_auth: %d method(s)\n", len(s.MachineAuth))
		for _, m := range s.MachineAuth {
			scope := "scopes: " + strings.Join(m.Scopes, ",")
			if m.ScopesClaim != "" {
				scope = "scopes from claim " + m.ScopesClaim
			}
			tenant := "tenant claim " + m.TenantClaim
			if m.TenantID != "" {
				tenant = "tenant " + m.TenantID
			}
			fmt.Fprintf(&b, "machine_auth.%s: %s, %s\n", m.Name, tenant, scope)
		}
	}
	if s.MachineAuthSingleUseLimit > 0 {
		fmt.Fprintf(&b, "machine_auth_single_use_limit: %d\n", s.MachineAuthSingleUseLimit)
	}
	return b.String()
}
