// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/editionseam"
)

// RunAuditAnchoring runs continuous audit anchoring until ctx is canceled. A
// deployment without the licensed anchoring returns at once.
func (s *Server) RunAuditAnchoring(ctx context.Context) {
	if s.anchoring != nil {
		s.anchoring.Run(ctx)
	}
}

// RunAuditAnchoringOnce performs one anchoring pass. It is exported so tests can
// drive the assembled server through one pass.
func (s *Server) RunAuditAnchoringOnce(ctx context.Context) (editionseam.AuditAnchorSummary, error) {
	if s.anchoring == nil {
		return editionseam.AuditAnchorSummary{}, nil
	}
	return s.anchoring.RunOnce(ctx)
}

// auditAnchoringStatus says what the status route answers about anchoring.
func (s *Server) auditAnchoringStatus() api.AuditAnchoringRuntime {
	if s.anchoring != nil {
		return s.anchoring.Status()
	}
	if s.anchorOffReason != nil {
		return api.AuditAnchoringRuntime{State: "off", Detail: *s.anchorOffReason}
	}
	return api.AuditAnchoringRuntime{State: "unlicensed", Detail: "Continuous audit anchoring is part of Enterprise audit compliance."}
}

// auditAnchorCadence is the continuous anchoring cadence the deployment runs
// at, or zero with the reason it is off.
func auditAnchorCadence(d Deps) (time.Duration, string) {
	switch {
	case d.AuditAnchorInterval <= 0:
		return 0, "Continuous anchoring is off: audit.anchor_interval is 0s."
	case !d.Protocols.TSA.Enabled:
		return 0, "Continuous anchoring is off: protocols.tsa is not enabled, so there is no timestamp authority."
	default:
		return d.AuditAnchorInterval, ""
	}
}

// auditAnchorIntervalFromConfig reads audit.anchor_interval; configuration
// validation has already refused an invalid value.
func auditAnchorIntervalFromConfig(cfg *config.Config) time.Duration {
	interval, err := cfg.Audit.AnchorIntervalDuration()
	if err != nil {
		return 0
	}
	return interval
}
