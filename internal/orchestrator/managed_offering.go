// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import "time"

// ManagedOfferingDeploymentModel is the deployment model a managed tenant records.
const ManagedOfferingDeploymentModel = "managed_provider"

// ManagedTenantProvisionRequest is the provider-plane command body for creating
// a hosted tenant. It is intentionally non-secret: credential handoff for a
// managed service happens through the normal tenant-scoped token/session paths,
// not through this topology command.
type ManagedTenantProvisionRequest struct {
	TenantID      string `json:"tenant_id"`
	Name          string `json:"name"`
	Region        string `json:"region,omitempty"`
	DataResidency string `json:"data_residency,omitempty"`
	Plan          string `json:"plan,omitempty"`
	SupportTier   string `json:"support_tier,omitempty"`
	SLOTier       string `json:"slo_tier,omitempty"`
	// AllowUnassignedNames is the operator's word that the first tenant's certificates from
	// the built-in issuing CA may stop renewing. The API reads it before it registers a
	// second tenant.
	AllowUnassignedNames bool `json:"allow_unassigned_names,omitempty"`
}

type ManagedTenant struct {
	TenantID         string    `json:"tenant_id"`
	Name             string    `json:"name"`
	ProviderTenantID string    `json:"provider_tenant_id"`
	DeploymentModel  string    `json:"deployment_model"`
	Managed          bool      `json:"managed"`
	Region           string    `json:"region,omitempty"`
	DataResidency    string    `json:"data_residency,omitempty"`
	Plan             string    `json:"plan,omitempty"`
	SupportTier      string    `json:"support_tier,omitempty"`
	SLOTier          string    `json:"slo_tier,omitempty"`
	ProvisionedBy    string    `json:"provisioned_by,omitempty"`
	CreatedAt        time.Time `json:"created_at"`
	EventSequence    uint64    `json:"event_sequence"`
}
