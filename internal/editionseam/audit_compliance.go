// SPDX-License-Identifier: BUSL-1.1

package editionseam

import (
	"context"
	"encoding/json"
	"log/slog"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/audit"
	"trstctl.com/trstctl/internal/auditanchor"
	"trstctl.com/trstctl/internal/crypto/jose"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/objectstore"
	"trstctl.com/trstctl/internal/observ"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/reportarchive"
	"trstctl.com/trstctl/internal/store"
)

// AuditRetentionWorker is supervised by core; its archival policy and execution
// are supplied only by the licensed composition root.
type AuditRetentionWorker interface {
	RunOnce(context.Context) (audit.Summary, error)
}

// AuditAnchoring is continuous audit anchoring: on its cadence it timestamps
// each tenant's full audit chain that grew since its last anchor and appends
// the anchor to that tenant's audit log (A147). Core runs it on the leader and
// shows its status; the licensed composition root supplies it.
type AuditAnchoring interface {
	Run(context.Context)
	RunOnce(context.Context) (AuditAnchorSummary, error)
	Status() api.AuditAnchoringRuntime
}

// ScheduledReports produces scheduled reports and runs the report retention.
// Core keeps the schedules, the runs, their reads and legal holds, and the
// outbox; without this nothing is produced and nothing is removed.
type ScheduledReports interface {
	Run(context.Context)
	RunOnce(context.Context) (int, error)
	// Deliver removes one report that the retention queued.
	Deliver(context.Context, orchestrator.Message) error
}

// ScheduledReportBuilder is what core's reporting does for the worker.
type ScheduledReportBuilder interface {
	BuildScheduledComplianceArtifact(ctx context.Context, tenantID string, schedule store.ComplianceReportSchedule, runID string, generatedAt time.Time) (json.RawMessage, error)
	VerifyScheduledComplianceArtifact(artifact []byte, run store.ComplianceReportRun) error
	ComplianceReportTicketApproved(store.ComplianceReportTicket) bool
}

// ScheduledReportDeps are the core services the report worker uses.
type ScheduledReportDeps struct {
	Store   *store.Store
	Orch    *orchestrator.Orchestrator
	Archive reportarchive.Archive
	Reports ScheduledReportBuilder
	// Retention is audit.report_retention; zero keeps every report.
	Retention time.Duration
	Logger    *slog.Logger
	// TenantDeferred returns nil when err says the tenant is out of service,
	// after logging it, and the error to report otherwise.
	TenantDeferred func(job, tenantID string, err error) error
}

// AuditAnchorSummary is what one anchoring pass did.
type AuditAnchorSummary struct {
	TenantsAnchored  int
	TenantsUnchanged int
}

// AuditTenants enumerates the tenants whose audit chains are anchored.
type AuditTenants interface {
	ListTenants(context.Context) ([]store.Tenant, error)
}

type AuditCheckpoints interface {
	audit.CheckpointSource
	audit.CheckpointSink
	WithAuditRetentionScope(context.Context, string, func(context.Context) error) error
}

type AuditComplianceDeps struct {
	Audit       *audit.Service
	Log         *events.Log
	Signer      *jose.SigningKey
	Checkpoints AuditCheckpoints
	Timestamper auditanchor.Timestamper
	Retention   time.Duration
	ArchiveDir  string
	// ArchiveStore, when set, takes the archive segments instead of ArchiveDir.
	ArchiveStore objectstore.Store
	// AnchorInterval is the continuous anchoring cadence; zero turns it off.
	AnchorInterval time.Duration
	Tenants        AuditTenants
	// AnchorOffReason says why AnchorInterval is zero.
	AnchorOffReason string
	Registry        *observ.Registry
	Logger          *slog.Logger
}

type AuditComplianceRuntime struct {
	Anchor    api.AuditAnchorFunc
	Retention AuditRetentionWorker
	Anchoring AuditAnchoring
	// Reports builds the report worker once core has its reporting services.
	Reports func(ScheduledReportDeps) ScheduledReports
}

type AuditComplianceFactory func(AuditComplianceDeps) AuditComplianceRuntime
