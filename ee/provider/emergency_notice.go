// SPDX-License-Identifier: LicenseRef-trstctl-Commercial

package provider

import (
	"context"
	"fmt"
	"log/slog"
	"time"
)

// AuditBreakGlassEnded is recorded in the customer's history when an emergency access runs out.
const AuditBreakGlassEnded = "provider.breakglass_ended"

// ProviderNotices tells a customer's administrators something by the workspace's channels. key
// makes a retry converge on one notice.
type ProviderNotices interface {
	QueueProviderNotice(ctx context.Context, tenantID, key, sentence string) error
}

// noticeWaitingRequest tells the customer that an emergency request waits for their consent.
func (s *Service) noticeWaitingRequest(ctx context.Context, grant BreakGlassGrant) error {
	if s.notices == nil || !grant.PolicyConsentRequired {
		return nil
	}
	return s.notices.QueueProviderNotice(ctx, grant.TenantID, "emergency-request:"+grant.ID, fmt.Sprintf(
		"Your provider asks for emergency access (%s): %s. It waits for your consent until %s. Open Operations, System in the console to decide.",
		grant.OperatorEmail, grant.Reason, grant.ExpiresAt.UTC().Format("2006-01-02 15:04 UTC")))
}

const (
	accessEndSweepEvery = time.Minute
	// accessEndLookBack is how far back an access that ran out while the control plane was
	// stopped is still recorded.
	accessEndLookBack = 7 * 24 * time.Hour
	accessEndPageSize = 25
)

// AccessEndRecorder writes, once, the end of each emergency access into the customer's history.
type AccessEndRecorder struct {
	Store     Store
	Mutations MutationSink
	Log       *slog.Logger
	Clock     func() time.Time
}

// Name identifies the worker.
func (w *AccessEndRecorder) Name() string { return "provider.emergency_access_end" }

// Run sweeps until ctx ends.
func (w *AccessEndRecorder) Run(ctx context.Context) error {
	ticker := time.NewTicker(accessEndSweepEvery)
	defer ticker.Stop()
	for {
		if err := w.Sweep(ctx); err != nil && ctx.Err() == nil && w.Log != nil {
			w.Log.Warn("the end of emergency access could not be recorded; it is tried again", slog.Any("error", err))
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}

// Sweep records every consented or used access that has run out. The command key is the grant's,
// so a second sweep, or a second replica, converges on the first record.
func (w *AccessEndRecorder) Sweep(ctx context.Context) error {
	now := time.Now().UTC()
	if w.Clock != nil {
		now = w.Clock()
	}
	customers, err := w.Store.ListTenants(ctx)
	if err != nil {
		return err
	}
	for _, customer := range customers {
		if customer.Status != TenantActive && customer.Status != TenantSuspended {
			continue
		}
		grants, err := w.Store.ListBreakGlassGrants(ctx, customer.ID, accessEndPageSize, "")
		if err != nil {
			return err
		}
		for _, grant := range grants {
			if grant.ExpiresAt.After(now) || grant.ExpiresAt.Before(now.Add(-accessEndLookBack)) || !grant.DeniedAt.IsZero() {
				continue
			}
			audit := AuditEvent{Type: AuditBreakGlassEnded, TenantID: customer.ID, OperatorID: grant.OperatorID,
				OperatorEmail: grant.OperatorEmail, GrantID: grant.ID, At: grant.ExpiresAt.UTC()}
			if _, err := w.Mutations.Append(ctx, "emergency-access-ended:"+grant.ID, AuditBreakGlassEnded, customer.ID,
				AuthorityEvent{Audit: audit, EffectiveAt: audit.At}); err != nil {
				return err
			}
		}
	}
	return nil
}
