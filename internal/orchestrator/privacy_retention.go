// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"errors"
	"fmt"
	"time"

	"trstctl.com/trstctl/internal/privacy"
	"trstctl.com/trstctl/internal/store"
)

// PrivacyRetentionSummary reports one worker pass.
type PrivacyRetentionSummary struct {
	TenantsProcessed int
	RunsRecorded     int
	RowsAnonymized   int
	Counts           map[string]int
}

// PrivacyRetentionWorker runs the non-audit PII retention policy across tenants.
type PrivacyRetentionWorker struct {
	orch   *Orchestrator
	store  *store.Store
	policy privacy.RetentionPolicy
	source privacy.RetentionPolicySource
	now    func() time.Time
}

// NewPrivacyRetentionWorker returns a worker for the configured policy.
func NewPrivacyRetentionWorker(orch *Orchestrator, st *store.Store, policy privacy.RetentionPolicy, sources ...privacy.RetentionPolicySource) *PrivacyRetentionWorker {
	var source privacy.RetentionPolicySource
	if len(sources) > 0 {
		source = sources[0]
	}
	return &PrivacyRetentionWorker{orch: orch, store: st, policy: policy.WithDefaults(), source: source, now: time.Now}
}

// RunOnce performs one pass across all tenants. Tenant enumeration is a system
// operation; each retention command re-enters the tenant-scoped event/projection
// path before changing read-model rows.
func (w *PrivacyRetentionWorker) RunOnce(ctx context.Context) (PrivacyRetentionSummary, error) {
	sum := PrivacyRetentionSummary{Counts: map[string]int{}}
	if w == nil || w.orch == nil || w.store == nil {
		return sum, nil
	}
	tenants, err := w.store.ListTenants(ctx)
	if err != nil {
		return sum, fmt.Errorf("privacy retention: list tenants: %w", err)
	}
	now := w.now().UTC()
	ids := make([]string, 0, len(tenants))
	for _, tenant := range tenants {
		ids = append(ids, tenant.TenantID)
	}
	return w.runTenants(ctx, ids, func(ctx context.Context, tenantID string) (map[string]int, error) {
		policy, err := privacy.ResolveRetentionPolicy(ctx, w.source, tenantID, w.policy)
		if err != nil {
			return nil, fmt.Errorf("policy: %w", err)
		}
		run, err := w.orch.EnforcePrivacyRetention(ctx, tenantID, policy, now)
		if err != nil {
			return nil, err
		}
		return run.Counts, nil
	})
}

// runTenants applies enforce to each tenant. One tenant's failure is recorded
// and the pass goes on to the next (N0215): a tenant whose rows break its own
// retention command must not stop the tenants after it, chosen only by id
// order. The errors come back joined; a canceled context stops the pass.
func (w *PrivacyRetentionWorker) runTenants(ctx context.Context, tenantIDs []string,
	enforce func(ctx context.Context, tenantID string) (map[string]int, error)) (PrivacyRetentionSummary, error) {
	sum := PrivacyRetentionSummary{Counts: map[string]int{}}
	var failures []error
	for _, tenantID := range tenantIDs {
		if err := ctx.Err(); err != nil {
			failures = append(failures, err)
			break
		}
		counts, err := enforce(ctx, tenantID)
		if err != nil {
			failures = append(failures, fmt.Errorf("privacy retention: tenant %s: %w", tenantID, err))
			continue
		}
		sum.TenantsProcessed++
		sum.RunsRecorded++
		for k, v := range counts {
			sum.Counts[k] += v
			sum.RowsAnonymized += v
		}
	}
	return sum, errors.Join(failures...)
}
