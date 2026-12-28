// SPDX-License-Identifier: LicenseRef-trstctl-EE

package providerservices

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/usage"
)

// ProvisionManagedTenant appends the hosted tenant's tenant.registered event and
// lets the projector build the tenant row. The provider tenant is recorded as
// event metadata; it is not used as the row's tenant_id, so the hosted tenant gets
// its own RLS boundary from the first projected row.
func (c Commands) ProvisionManagedTenant(
	ctx context.Context,
	providerTenantID, idempotencyKey string,
	in orchestrator.ManagedTenantProvisionRequest,
) (orchestrator.ManagedTenant, error) {
	return c.ProvisionManagedTenantWithinBand(ctx, providerTenantID, idempotencyKey, in, 0)
}

// ErrManagedTenantBandExhausted (A92) is the create path's refusal when the
// licensed tenant band already holds as many managed tenants as it allows.
// It wraps usage.ErrQuotaExhausted so the API answers a structured 429.
var ErrManagedTenantBandExhausted = fmt.Errorf("%w: managed tenant band", usage.ErrQuotaExhausted)

// ProvisionManagedTenantWithinBand is ProvisionManagedTenant gated by the
// licensed tenant band (A92). band 0 means unlimited. The count and the
// registration run under the projection lock so two replicas cannot both
// admit the last slot.
func (c Commands) ProvisionManagedTenantWithinBand(
	ctx context.Context,
	providerTenantID, idempotencyKey string,
	in orchestrator.ManagedTenantProvisionRequest,
	band int,
) (orchestrator.ManagedTenant, error) {
	if c.Orchestrator == nil || c.Store() == nil {
		return orchestrator.ManagedTenant{}, errors.New("orchestrator: managed offering is not configured")
	}
	if band <= 0 {
		return c.provisionManagedTenant(ctx, providerTenantID, idempotencyKey, in)
	}
	var out orchestrator.ManagedTenant
	err := c.Store().WithPrivacyReadModelReplacementBarrier(ctx, func(privacyCtx context.Context) error {
		return c.Store().WithProjectionLock(privacyCtx, func(lockCtx context.Context) error {
			// An exact replay of an admitted request must still answer, so the
			// band is compared before a NEW registration only: a tenant already
			// registered under this idempotency key is returned by the
			// registration command itself.
			if _, err := c.Store().GetTenant(lockCtx, strings.TrimSpace(in.TenantID)); err != nil {
				count, err := c.Store().CountManagedTenants(lockCtx)
				if err != nil {
					return fmt.Errorf("%w: managed tenant count: %v", usage.ErrQuotaUnavailable, err)
				}
				if count >= band {
					return fmt.Errorf("%w: the licensed tenant band already holds %d of %d managed tenants; offboard a hosted tenant or license a larger band before provisioning another", ErrManagedTenantBandExhausted, count, band)
				}
			}
			var err error
			out, err = c.provisionManagedTenant(lockCtx, providerTenantID, idempotencyKey, in)
			return err
		})
	})
	return out, err
}

func (c Commands) provisionManagedTenant(
	ctx context.Context,
	providerTenantID, idempotencyKey string,
	in orchestrator.ManagedTenantProvisionRequest,
) (orchestrator.ManagedTenant, error) {
	providerTenantID = strings.TrimSpace(providerTenantID)
	if providerTenantID == "" {
		return orchestrator.ManagedTenant{}, errors.New("orchestrator: provider tenant id is required")
	}
	in = normalizeManagedTenantProvision(in)
	if err := validateManagedTenantProvision(in); err != nil {
		return orchestrator.ManagedTenant{}, err
	}
	idempotencyKey = strings.TrimSpace(idempotencyKey)
	if idempotencyKey == "" {
		return orchestrator.ManagedTenant{}, errors.New("orchestrator: managed tenant idempotency key is required")
	}
	actor := ""
	if a, ok := events.ActorFromContext(ctx); ok {
		actor = a.Subject
	}
	requestMaterial, err := json.Marshal(struct {
		ProviderTenantID string                                     `json:"provider_tenant_id"`
		Request          orchestrator.ManagedTenantProvisionRequest `json:"request"`
	}{
		ProviderTenantID: providerTenantID,
		Request:          in,
	})
	if err != nil {
		return orchestrator.ManagedTenant{}, err
	}
	ev, err := c.RegisterTenantCommand(
		ctx,
		orchestrator.TenantRegistrationCommand{
			TenantID: in.TenantID, Name: in.Name, IdempotencyKey: idempotencyKey,
			RequestMaterial: requestMaterial,
			PayloadAt: func(eventTime time.Time) ([]byte, error) {
				return json.Marshal(projections.ManagedTenantRegistered{
					Name: in.Name,
					ManagedOffering: projections.ManagedOfferingMetadata{
						Enabled:          true,
						DeploymentModel:  orchestrator.ManagedOfferingDeploymentModel,
						ProviderTenantID: providerTenantID,
						Region:           in.Region,
						DataResidency:    in.DataResidency,
						Plan:             in.Plan,
						SupportTier:      in.SupportTier,
						SLOTier:          in.SLOTier,
						ProvisionedBy:    actor,
						ProvisionedAt:    eventTime.UTC().Truncate(time.Second),
					},
					// Owner decision 2026-10-24: a new tenant starts with
					// control-plane key generation off. The decision rides on
					// the registration, so there is no moment without it.
					ControlPlaneKeygen: &projections.ControlPlaneKeygenSet{
						Enabled: false, Source: store.ControlPlaneKeygenSourceRegistration,
						Reason: "a new tenant starts with control-plane key generation off",
						SetBy:  "system:" + store.ControlPlaneKeygenSourceRegistration, SetAt: eventTime.UTC(),
					},
				})
			},
		},
	)
	if err != nil {
		return orchestrator.ManagedTenant{}, err
	}
	projected, err := c.Store().GetTenant(ctx, in.TenantID)
	if err != nil {
		return orchestrator.ManagedTenant{}, fmt.Errorf("orchestrator: load projected managed tenant %s: %w", in.TenantID, err)
	}
	return orchestrator.ManagedTenant{
		TenantID:         projected.TenantID,
		Name:             projected.Name,
		ProviderTenantID: providerTenantID,
		DeploymentModel:  orchestrator.ManagedOfferingDeploymentModel,
		Managed:          true,
		Region:           in.Region,
		DataResidency:    in.DataResidency,
		Plan:             in.Plan,
		SupportTier:      in.SupportTier,
		SLOTier:          in.SLOTier,
		ProvisionedBy:    actor,
		CreatedAt:        projected.CreatedAt,
		EventSequence:    ev.Sequence,
	}, nil
}

func normalizeManagedTenantProvision(in orchestrator.ManagedTenantProvisionRequest) orchestrator.ManagedTenantProvisionRequest {
	in.TenantID = strings.TrimSpace(in.TenantID)
	in.Name = strings.TrimSpace(in.Name)
	in.Region = strings.TrimSpace(in.Region)
	in.DataResidency = strings.TrimSpace(in.DataResidency)
	in.Plan = strings.TrimSpace(in.Plan)
	in.SupportTier = strings.TrimSpace(in.SupportTier)
	in.SLOTier = strings.TrimSpace(in.SLOTier)
	return in
}

func validateManagedTenantProvision(in orchestrator.ManagedTenantProvisionRequest) error {
	if in.TenantID == "" {
		return errors.New("tenant_id is required")
	}
	if _, err := uuid.Parse(in.TenantID); err != nil {
		return errors.New("tenant_id must be a UUID")
	}
	if in.Name == "" {
		return errors.New("name is required")
	}
	if len(in.Name) > 120 {
		return errors.New("name must be 120 characters or fewer")
	}
	for label, value := range map[string]string{
		"region":         in.Region,
		"data_residency": in.DataResidency,
		"plan":           in.Plan,
		"support_tier":   in.SupportTier,
		"slo_tier":       in.SLOTier,
	} {
		if len(value) > 80 {
			return fmt.Errorf("%s must be 80 characters or fewer", label)
		}
	}
	return nil
}

// ProvisionManagedTenant registers a managed customer for the served API, within
// the licensed tenant band.
func ProvisionManagedTenant(ctx context.Context, orch *orchestrator.Orchestrator, providerTenantID, idempotencyKey string,
	in orchestrator.ManagedTenantProvisionRequest, band int,
) (orchestrator.ManagedTenant, error) {
	return Commands{Orchestrator: orch}.ProvisionManagedTenantWithinBand(ctx, providerTenantID, idempotencyKey, in, band)
}
