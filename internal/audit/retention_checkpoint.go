// SPDX-License-Identifier: BUSL-1.1

package audit

import (
	"context"
	"errors"
	"fmt"
	"math"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/tenantview"
)

// EventTypeArchived is the event appended after a retention run, recording that a
// segment of audit records was archived to cold storage and retired from the live
// audit-query view. The underlying AN-2 domain-event envelopes stay in JetStream:
// projection rebuild, privacy rewrite, and disaster recovery still need them.
const (
	EventTypeArchived = "audit.archived"

	// ArchivedEventSchemaVersion is version 2 because the original v1 event used
	// a tenant-local boundary and segment-local count. Those coordinates cannot
	// reconstruct a global event-log checkpoint after PostgreSQL loss.
	ArchivedEventSchemaVersion = 2

	// ArchivedEventRefSchemaVersion names the boundary by the tenant's keyed
	// reference instead of the deployment-wide stream sequence (C0543, M0067):
	// the sequence counts every tenant's events, and a tenant reads this event.
	// Version 2 stays readable for retained history.
	ArchivedEventRefSchemaVersion = 3
)

// ArchivedEvent is the durable, replayable payload of EventTypeArchived. It uses
// the global event-stream boundary and cumulative tenant record count so an
// event-only restore can reconstruct the exact logical audit checkpoint.
type ArchivedEvent struct {
	Count int `json:"count"`
	// BoundaryRef is the tenant's keyed reference for the boundary's stream
	// sequence (version 3), or that raw sequence (version 2). Resolve it with
	// Boundary: a reference carries no order, so a comparison is made on the
	// resolved sequence only.
	BoundaryRef           uint64 `json:"boundary_sequence"`
	BoundaryHash          string `json:"boundary_hash"`
	ArchiveURI            string `json:"archive_uri"`
	SourceHistoryRetained bool   `json:"source_history_retained"`
	// SignerJWKS is the public JWK Set of the audit key that signed the
	// archived segment, recorded when it was archived (A234-L1). After the
	// audit key is rotated, the tenant's download verifies the segment with
	// this retained public key from the immutable event log; a segment
	// archived before it was recorded verifies only with the current key.
	SignerJWKS string `json:"signer_jwks,omitempty"`
}

// ArchivedBoundaryRef is the value a version 3 event carries for the stream
// sequence seq of a tenant's boundary. A sequence that cannot be referenced
// becomes zero, which every reader refuses.
func ArchivedBoundaryRef(tenantID string, seq uint64) uint64 {
	if seq == 0 || seq > math.MaxInt64 {
		return 0
	}
	ref := tenantview.EncodeRef(tenantID, tenantview.StreamPosition, int64(seq)) // #nosec G115 -- seq is at most MaxInt64 (CWE-190)
	if ref <= 0 {
		return 0
	}
	return uint64(ref)
}

// Boundary resolves the event's boundary to the raw stream sequence under the
// strict shape rule: version 3 must carry a reference, version 2 a raw
// sequence. ok is false for the wrong shape, an unknown version, or a value
// this deployment did not make for the tenant.
func (e ArchivedEvent) Boundary(tenantID string, schemaVersion int) (uint64, bool) {
	if e.BoundaryRef > math.MaxInt64 {
		return 0, false
	}
	if schemaVersion == 0 {
		schemaVersion = events.DefaultSchemaVersion
	}
	if schemaVersion != ArchivedEventSchemaVersion && schemaVersion != ArchivedEventRefSchemaVersion {
		return 0, false
	}
	v := int64(e.BoundaryRef) // #nosec G115 -- BoundaryRef is at most MaxInt64 (CWE-190)
	if (schemaVersion == ArchivedEventRefSchemaVersion) != tenantview.IsRef(v) {
		return 0, false
	}
	raw, ok := tenantview.DecodeRef(tenantID, tenantview.StreamPosition, v)
	if !ok {
		return 0, false
	}
	return uint64(raw), true // #nosec G115 -- DecodeRef returns a positive value (CWE-190)
}

// Summary reports what a retention run did — surfaced as metrics by the server.
type Summary struct {
	TenantsProcessed      int
	SegmentsArchived      int
	RecordsArchived       int
	RecordsSourceRetained int
	// RecordsPruned remains for metrics/API compatibility. It is always zero:
	// deleting audit records from the shared AN-2 source makes rebuild lossy.
	RecordsPruned int
}

// VerifyCheckpointSourceRetained proves that the exact tenant-event cardinality
// covered by a sealed audit checkpoint is still present in the shared AN-2 event
// source. The checkpoint hash is intentionally not recomputed: an authorized
// privacy rewrite may pseudonymize the retained hidden prefix while preserving
// every stream position and envelope identity. Cardinality through the fixed
// global boundary still detects any legacy physical prune because no later append
// can occupy an earlier stream position.
func VerifyCheckpointSourceRetained(
	ctx context.Context,
	log *events.Log,
	checkpoint Checkpoint,
) error {
	if log == nil {
		return errors.New("audit: retained-source verification requires an event log")
	}
	if checkpoint.TenantID == "" || checkpoint.BoundarySeq == 0 ||
		checkpoint.RecordCount <= 0 || checkpoint.BoundaryHash == "" ||
		checkpoint.ArchiveURI == "" {
		return errors.New("audit: retained-source verification requires a complete checkpoint")
	}
	head, err := log.LastSequence(ctx)
	if err != nil {
		return fmt.Errorf("audit: read event head for retained-source verification: %w", err)
	}
	if checkpoint.BoundarySeq > head {
		return fmt.Errorf(
			"audit: checkpoint boundary %d is outside event head %d",
			checkpoint.BoundarySeq, head,
		)
	}
	count := 0
	if err := log.ReplayThrough(ctx, 1, checkpoint.BoundarySeq, func(event events.Event) error {
		if event.TenantID == checkpoint.TenantID {
			count++
		}
		return nil
	}); err != nil {
		return fmt.Errorf("audit: verify retained checkpoint source: %w", err)
	}
	if count != checkpoint.RecordCount {
		return fmt.Errorf(
			"audit: checkpoint source history is incomplete for tenant %s: retained %d of %d events through sequence %d; refusing lossy retention/rebuild",
			checkpoint.TenantID, count, checkpoint.RecordCount, checkpoint.BoundarySeq,
		)
	}
	return nil
}
