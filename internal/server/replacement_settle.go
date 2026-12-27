// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"errors"
	"fmt"
	"time"

	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// settleReplacements gives a site back to the identity that a replacement did not take it
// from: at once when the host restored the original certificate, and, when the replacement
// was never installed, as soon as the original is due so that its renewal is not late.
func (s *Server) settleReplacements(ctx context.Context, now time.Time) error {
	tenants, err := s.store.TenantsWithReplacements(ctx)
	if err != nil {
		return fmt.Errorf("replacement candidates: %w", err)
	}
	var failures []error
	for _, tenant := range tenants {
		ready, err := s.lifecycleTenantReady(ctx, tenant, "replacements")
		if err != nil || !ready {
			failures = append(failures, err)
			continue
		}
		if err := s.settleTenantReplacements(ctx, tenant, now); err != nil {
			failures = append(failures, s.lifecycleTenantError("replacements", tenant, err))
		}
	}
	return errors.Join(failures...)
}

func (s *Server) settleTenantReplacements(ctx context.Context, tenant string, now time.Time) error {
	rows, err := s.store.ListUnfinishedReplacements(ctx, tenant, "")
	if err != nil {
		return err
	}
	var failures store.RowFailures
	for _, row := range rows {
		due := row.Restored
		if !due {
			if due, err = s.originalIsDue(ctx, tenant, row.OriginalID, now); err != nil {
				if stop := failures.Keep(ctx, "identity "+row.OriginalID, err); stop != nil {
					return stop
				}
				continue
			}
		}
		if !due {
			continue
		}
		if !row.Restored && row.TargetID != "" {
			_, err = s.orch.CancelConnectorTargetWork(ctx, tenant, orchestrator.CancelConnectorWorkRequest{
				TargetID: row.TargetID, IdentityID: row.IdentityID, RequestedBy: "lifecycle",
				Reason: "the original is renewed because this replacement was never installed"})
		}
		if err == nil || row.Restored {
			err = s.orch.EndReplacement(ctx, tenant, row)
		}
		if err != nil {
			if stop := failures.Keep(ctx, "replacement "+row.IdentityID, err); stop != nil {
				return stop
			}
		}
	}
	return failures.Err()
}

// originalIsDue says whether the certificate that the original serves is due for renewal.
func (s *Server) originalIsDue(ctx context.Context, tenant, identityID string, now time.Time) (bool, error) {
	fingerprint, deployed, err := s.store.LatestDeployedCertificateFingerprintForIdentity(ctx, tenant, identityID)
	if err != nil || !deployed {
		return false, err
	}
	certificate, err := s.store.GetCertificateByFingerprint(ctx, tenant, fingerprint)
	if err != nil {
		return false, err
	}
	_, due, err := s.lifecycleRenewalReasonForCertificate(ctx, tenant, certificate, now, now.Add(s.lifecycleRenewBefore))
	return due, err
}
