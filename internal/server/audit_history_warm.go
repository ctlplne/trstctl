// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"log/slog"
)

// RunAuditHistoryWarmUp reads the retained change history of every organization into
// memory once after the start, in the background. Every replica does it for itself.
func (s *Server) RunAuditHistoryWarmUp(ctx context.Context) {
	if s == nil || s.store == nil || s.audit == nil {
		return
	}
	tenants, err := s.store.ListTenants(ctx)
	if err != nil {
		s.logger.Warn("the change history is read at the first question, not ahead of it", slog.String("cause", err.Error()))
		return
	}
	for _, tenant := range tenants {
		// A failure costs the first question its head start and nothing else.
		if err := s.audit.Warm(ctx, tenant.TenantID); err != nil && ctx.Err() == nil {
			s.logger.Warn("the change history of an organization could not be read ahead of the first question",
				slog.String("tenant_id", tenant.TenantID), slog.String("cause", err.Error()))
		}
	}
}
