// SPDX-License-Identifier: BUSL-1.1

package audit

import (
	"context"
	"errors"
	"time"

	"trstctl.com/trstctl/internal/auditsink"
	"trstctl.com/trstctl/internal/events"
)

// logAuditor adapts the AN-2 event log to the auditsink.Auditor write seam. It is
// the REAL production adapter the subsystems' audit calls flow through once wired:
// an Audit becomes an events.Log.Append, and — this is the CODE-001 fix — the
// append error is RETURNED, not swallowed. A failed append (NATS down,
// backpressure, marshal error) therefore surfaces to the caller, where a
// source-of-truth path can fail closed and an after-the-fact path can log+count
// the drop (auditsink.Emit) rather than silently losing the event.
//
// Before this adapter the only auditsink.Auditor implementations were the Nop and
// the test Recorder, so every `_ = x.Audit(...)` discard was latent; this makes
// the write seam real and error-bearing, which is what makes handling the error
// at the call sites meaningful (CODE-001).
type logAuditor struct {
	log eventAppender
}

// eventAppender is the part of the event log the adapter writes with.
type eventAppender interface {
	Append(ctx context.Context, e events.Event) (events.Event, error)
}

// auditRetryTimeout bounds the one retry of an append that was cut short. The
// retry is detached from the request, whose deadline may be what cut the first
// attempt short.
const auditRetryTimeout = 10 * time.Second

// NewAuditor returns an auditsink.Auditor backed by the event log. Each Audit
// appends an immutable event (the source of truth; the audit trail and read model
// are projections of it, AN-2) and returns the append error so the caller can act
// on a failed write instead of dropping it.
func NewAuditor(log *events.Log) auditsink.Auditor {
	return &logAuditor{log: log}
}

// Audit implements auditsink.Auditor by appending the event to the log. It
// returns the append error verbatim (CODE-001): callers must not discard it.
func (a *logAuditor) Audit(ctx context.Context, eventType, tenantID string, data []byte) error {
	return a.AuditVersioned(ctx, eventType, tenantID, events.DefaultSchemaVersion, data)
}

// AuditVersioned keeps the event schema version on the immutable log envelope.
//
// An append can fail after the broker stored the event: the request's deadline
// passes while the acknowledgement is read back. The caller would then be told
// the record is missing when it exists. The event carries its identity from the
// first attempt, so one retry either stores it or finds it already stored, and
// the log never holds it twice.
func (a *logAuditor) AuditVersioned(ctx context.Context, eventType, tenantID string, schemaVersion int, data []byte) error {
	mintedCtx, id := events.MintEventID(ctx)
	event := events.Event{ID: id, Type: eventType, TenantID: tenantID, SchemaVersion: schemaVersion, Data: data}
	_, err := a.log.Append(mintedCtx, event)
	if err == nil || !appendMayHaveStored(err) {
		return err
	}
	retryCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), auditRetryTimeout)
	defer cancel()
	_, err = a.log.Append(retryCtx, event)
	return err
}

// appendMayHaveStored reports whether an append failed in a way that leaves
// open whether the event reached the log.
func appendMayHaveStored(err error) bool {
	return errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) ||
		errors.Is(err, events.ErrPublish) || errors.Is(err, events.ErrGenerationChanged)
}
