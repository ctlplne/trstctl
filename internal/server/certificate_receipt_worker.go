// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"log/slog"
	"time"

	"trstctl.com/trstctl/internal/projections"
)

const (
	certificateReceiptSweepInterval = time.Minute
	// certificateRecoveryPointLag is how far behind a tenant's verified point
	// may fall before the sweep moves it.
	certificateRecoveryPointLag = 1_000
)

// RunCertificateReceiptUpkeep keeps certificate lookups short: it fills the
// lookup fields of older receipts, and moves a lagging verified point.
func (s *Server) RunCertificateReceiptUpkeep(ctx context.Context) {
	if s.store == nil || s.log == nil || s.orch == nil {
		return
	}
	ticker := time.NewTicker(certificateReceiptSweepInterval)
	defer ticker.Stop()
	for {
		if err := s.runCertificateReceiptUpkeepOnce(ctx); err != nil && ctx.Err() == nil && s.logger != nil {
			s.logger.Warn("certificate lookup upkeep incomplete; retrying on the next sweep", slog.String("error", err.Error()))
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// One batch or one span per tenant and round, so a tenant with a long history
// does not hold the others back. A tenant that fails is left for the next sweep.
func (s *Server) runCertificateReceiptUpkeepOnce(ctx context.Context) error {
	tenants, err := s.store.ListTenants(ctx)
	if err != nil {
		return err
	}
	pending := make([]string, len(tenants))
	for i, tenant := range tenants {
		pending[i] = tenant.TenantID
	}
	projector := projections.New(s.store)
	var failed error
	for len(pending) > 0 {
		next := pending[:0]
		for _, tenantID := range pending {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			// One cheap read decides for a tenant with nothing to do.
			coverage, err := s.store.CertificateReceiptCoverage(ctx, tenantID)
			more := false
			if err == nil && coverage.Unfilled {
				more, err = projector.FillCertificateReceiptLookups(ctx, s.log, tenantID)
			}
			if err == nil && !more {
				var lags bool
				lags, err = s.store.CertificateRecoveryPointLags(ctx, tenantID, certificateRecoveryPointLag)
				if err == nil && lags {
					err = s.orch.AdvanceCertificateRecoveryPoint(ctx, tenantID)
				}
			}
			if err != nil {
				failed = err
				continue
			}
			if more {
				next = append(next, tenantID)
			}
		}
		pending = next
	}
	return failed
}
