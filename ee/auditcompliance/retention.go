// SPDX-License-Identifier: LicenseRef-trstctl-EE

package auditcompliance

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/audit"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/jose"
	"trstctl.com/trstctl/internal/events"
)

// Archiver writes a signed, offline-verifiable audit segment to durable cold
// storage, confirms the storage holds it, and returns a locator. DirArchiver
// writes to a local directory (audit.archive_dir); ObjectArchiver writes to the
// S3-compatible object store under the tenant's prefix
// (audit.archive_object_store).
type Archiver interface {
	Archive(ctx context.Context, tenantID string, boundarySeq uint64, signedBundle string) (uri string, err error)
}

// DirArchiver writes each segment as <dir>/<tenant>/audit-<boundarySeq>.jws with
// owner-only permissions. The file is a compact JWS — the offline-verifiable
// evidence an auditor recovers and checks with VerifyRetentionBundle and a
// separately pinned copy of the service's verification keys.
type DirArchiver struct{ Dir string }

// Archive writes the signed bundle and returns its path.
func (a DirArchiver) Archive(_ context.Context, tenantID string, boundarySeq uint64, signedBundle string) (string, error) {
	if a.Dir == "" {
		return "", errors.New("audit: archive dir is empty")
	}
	if tenantID == "" || tenantID == "." || tenantID == ".." || filepath.Base(tenantID) != tenantID {
		return "", errors.New("audit: archive scope is not a single path component")
	}
	dir := filepath.Join(a.Dir, tenantID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("audit: create archive dir: %w", err)
	}
	path := filepath.Join(dir, fmt.Sprintf("audit-%020d.jws", boundarySeq))
	if err := os.WriteFile(path, []byte(signedBundle), 0o600); err != nil {
		return "", fmt.Errorf("audit: write archive %q: %w", path, err)
	}
	// Read back what landed: the checkpoint advances only over the verified
	// segment's exact bytes.
	stored, err := os.ReadFile(path) // #nosec G304 -- the archive path built above under the operator's archive dir (CWE-22)
	if err != nil {
		return "", fmt.Errorf("audit: read back archive %q: %w", path, err)
	}
	if string(stored) != signedBundle {
		return "", fmt.Errorf("audit: archive %q does not hold the verified segment", path)
	}
	return path, nil
}

// Checkpoints supplies the same tenant-scoped archive boundary for reads and writes.
type Checkpoints interface {
	audit.CheckpointSource
	audit.CheckpointSink
	WithAuditRetentionScope(context.Context, string, func(context.Context) error) error
}

// RetentionWorker archives audit records older than Retention and advances the
// live audit-query floor while preserving the AN-2 source envelopes needed for
// projection rebuild. One run, per tenant: take the leading due records, sign
// them as an offline-verifiable bundle, VERIFY it, archive it, SEAL the survivors'
// chain checkpoint, and emit an audit event. Search starts after the checkpoint,
// so the segment leaves the served hot view; JetStream retains it for recovery.
type RetentionWorker struct {
	svc         *audit.Service
	log         *events.Log
	archiver    Archiver
	sink        Checkpoints
	checkpoints audit.CheckpointSource
	signer      *jose.SigningKey
	retention   time.Duration
	now         func() time.Time
	// The partitions seen so far and the position they were read through, so
	// that a later run reads only what was appended since.
	seenMu      sync.Mutex
	seen        map[string]bool
	seenThrough uint64
}

// Keep an archive signing request well below the signer's 1 MiB gRPC ceiling.
// The bound also keeps each durable file and history read manageable when a
// long-running deployment catches up on years of retained audit history.
const maxArchiveSigningPayloadBytes = 512 << 10

// maxSingleRecordArchivePayloadBytes bounds a segment that holds one record
// too large for an ordinary segment. It equals the signer's streamed artifact
// limit (signing.ArtifactStreamMaxBytes), and is above any record the event
// log's 1 MiB event limit allows.
const maxSingleRecordArchivePayloadBytes = 2 << 20

// NewRetentionWorker constructs the worker. svc must be the audit service wired
// with the same checkpoint source as sink, so a run's freshly sealed boundary is
// the anchor the next query and the next run see.
func NewRetentionWorker(svc *audit.Service, log *events.Log, archiver Archiver, sink Checkpoints, retention time.Duration, signer *jose.SigningKey) *RetentionWorker {
	return &RetentionWorker{svc: svc, log: log, archiver: archiver, sink: sink, checkpoints: sink, signer: signer, retention: retention, now: time.Now}
}

// RunOnce performs one retention pass across all tenants and reports what it did.
// A nil/zero retention is a no-op. It is bounded by the caller (the server runs it
// on the AN-7 background cadence, not per request).
func (w *RetentionWorker) RunOnce(ctx context.Context) (audit.Summary, error) {
	var sum audit.Summary
	if w.retention <= 0 {
		return sum, nil
	}
	cutoff := w.now().Add(-w.retention)
	tenants, err := w.liveTenants(ctx)
	if err != nil {
		return sum, err
	}
	// C0305: a tenant that fails is reported and skipped, so one tenant's
	// failure never stops the tenants sorted after it.
	var tenantErrors []error
	for _, tenant := range tenants {
		processed := false
		for {
			if err := ctx.Err(); err != nil {
				return sum, errors.Join(append(tenantErrors, err)...)
			}
			n, err := w.archiveTenant(ctx, tenant, cutoff)
			if err != nil {
				tenantErrors = append(tenantErrors, fmt.Errorf("audit retention: tenant %s: %w", tenant, err))
				break
			}
			if n == 0 {
				break
			}
			processed = true
			sum.SegmentsArchived++
			sum.RecordsArchived += n
			sum.RecordsSourceRetained += n
		}
		if processed {
			sum.TenantsProcessed++
		}
	}
	return sum, errors.Join(tenantErrors...)
}

// liveTenants returns the distinct tenants that have events in the log. It
// remembers them and the position it read through; a history that is now shorter
// is read again from the start.
func (w *RetentionWorker) liveTenants(ctx context.Context) ([]string, error) {
	w.seenMu.Lock()
	defer w.seenMu.Unlock()
	err := w.log.WithHistoryRead(ctx, func(readCtx context.Context) error {
		head, err := w.log.LastSequence(readCtx)
		if err != nil {
			return err
		}
		if w.seen == nil || head < w.seenThrough {
			w.seen, w.seenThrough = map[string]bool{}, 0
		}
		if head == w.seenThrough {
			return nil
		}
		err = w.log.ReplayThrough(readCtx, w.seenThrough+1, head, func(e events.Event) error {
			if e.TenantID == "" {
				return errors.New("audit retention: event has no partition")
			}
			if _, err := uuid.Parse(e.TenantID); err != nil && !events.IsLegacyProviderGlobalAudit(e) {
				return fmt.Errorf("audit retention: unsupported non-UUID event partition at sequence %d", e.Sequence)
			}
			w.seen[e.TenantID] = true
			return nil
		})
		if err != nil {
			return err
		}
		w.seenThrough = head
		return nil
	})
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(w.seen))
	for tenant := range w.seen {
		out = append(out, tenant)
	}
	sort.Strings(out)
	return out, nil
}

// archiveTenant archives one tenant's records older than cutoff, advances the
// logical live-query floor, and returns how many were processed.
func (w *RetentionWorker) archiveTenant(ctx context.Context, tenantID string, cutoff time.Time) (int, error) {
	var archived int
	err := w.sink.WithAuditRetentionScope(ctx, tenantID, func(scopeCtx context.Context) error {
		// Hold one immutable generation through archive, event, and checkpoint.
		// The separate scope election prevents duplicate segments across replicas;
		// retention no longer monopolizes the history rewrite operation lock that
		// ordinary Provider writes and metering need for short privacy checks.
		return w.log.WithHistoryRead(scopeCtx, func(readCtx context.Context) error {
			var err error
			archived, err = w.archiveTenantUnderOperation(readCtx, tenantID, cutoff)
			return err
		})
	})
	return archived, err
}

func (w *RetentionWorker) archiveTenantUnderOperation(
	ctx context.Context,
	tenantID string,
	cutoff time.Time,
) (int, error) {
	// A legacy process may have physically pruned the shared source after sealing a
	// checkpoint. Never finish that destructive operation: prove the complete
	// tenant prefix is still present before advancing retention. Missing source
	// history is a rebuild/DR blocker and must remain visible.
	if w.checkpoints != nil {
		checkpoint, ok, err := w.checkpoints.LatestAuditCheckpoint(ctx, tenantID)
		if err != nil {
			return 0, err
		}
		if ok {
			if err := audit.VerifyCheckpointSourceRetained(ctx, w.log, checkpoint); err != nil {
				return 0, err
			}
			// A recovery may run after the audit key rotated, so it records
			// no key: a retained event already names the key that signed it.
			if err := w.ensureArchivedEvent(ctx, checkpoint, ""); err != nil {
				return 0, err
			}
		}
	}

	var (
		segment  []audit.Record
		boundary audit.Record
		uri      string
	)
	// The outer history read pins this generation through checkpoint durability.
	// This nested read documents the archive-specific boundary and reuses its
	// re-entrant lease without borrowing another PostgreSQL session.
	err := w.log.WithHistoryRead(ctx, func(readCtx context.Context) error {
		// Survivors past the last sealed boundary, already hash-linked from it.
		recs, prevSeed, err := w.svc.SearchWithSeed(readCtx, audit.Query{TenantID: tenantID})
		if err != nil {
			return err
		}
		// The archivable segment is the leading run older than the cutoff. Taking a
		// contiguous-by-sequence prefix guarantees the remaining suffix is a clean
		// continuation whose hashes are unchanged.
		k := 0
		for k < len(recs) && !recs[k].Time.After(cutoff) {
			k++
		}
		if k == 0 {
			return nil
		}
		// A remote artifact signer accepts bounded messages. Find the largest
		// contiguous prefix that fits, so a busy tenant makes progress without
		// raising the signer's transport limit or breaking the hash chain.
		low, high, fit := 1, k, 0
		for low <= high {
			middle := low + (high-low)/2
			candidate := recs[:middle]
			payload, err := w.marshalSegment(tenantID, prevSeed, candidate[len(candidate)-1].Hash, candidate)
			if err != nil {
				return err
			}
			if len(payload) <= maxArchiveSigningPayloadBytes {
				fit = middle
				low = middle + 1
			} else {
				high = middle - 1
			}
		}
		if fit == 0 {
			// One record larger than a whole segment may be (an event can be
			// up to 1 MiB). It is archived as a segment of its own, so it
			// never stops the records behind it (C0305). The signer takes a
			// body of this size in frames.
			payload, err := w.marshalSegment(tenantID, prevSeed, recs[0].Hash, recs[:1])
			if err != nil {
				return err
			}
			if len(payload) > maxSingleRecordArchivePayloadBytes {
				return fmt.Errorf("audit record %d exceeds the %d-byte limit for a record archived alone", recs[0].Sequence, maxSingleRecordArchivePayloadBytes)
			}
			fit = 1
		}
		segment = recs[:fit]
		boundary = segment[len(segment)-1]

		if boundary.StreamSequence == 0 {
			return errors.New("audit: retention boundary is missing stream sequence")
		}

		// 1) Archive: sign the segment as a self-contained, offline-verifiable bundle.
		signed, err := w.signSegment(tenantID, prevSeed, boundary.Hash, segment)
		if err != nil {
			return err
		}
		// 2) Verify it recovers and its chain checks out BEFORE advancing the
		// served-view checkpoint.
		if _, err := audit.VerifyRetentionBundle(signed, w.svc.VerificationKeys()); err != nil {
			return fmt.Errorf("archived segment failed verification — checkpoint not advanced: %w", err)
		}
		uri, err = w.archiver.Archive(readCtx, tenantID, boundary.Sequence, signed)
		return err
	})
	if err != nil {
		return 0, err
	}
	if len(segment) == 0 {
		return 0, nil
	}
	checkpoint := audit.Checkpoint{
		TenantID: tenantID, BoundarySeq: boundary.StreamSequence, BoundaryHash: boundary.Hash,
		RecordCount: int(boundary.Sequence), ArchiveURI: uri, // #nosec G115 -- event sequence/count fits int64 by construction; bounded by the log (CWE-190)
	}
	for _, r := range segment {
		if r.StreamSequence == 0 {
			return 0, fmt.Errorf("audit: record %d missing stream sequence", r.Sequence)
		}
	}
	// A234-L1: the public key that signed the segment rides with its event,
	// read in the run that signed it, so a download after the audit key
	// rotates still verifies the segment.
	signerJWKS, err := w.svc.PublicVerificationJWKS()
	if err != nil {
		return 0, fmt.Errorf("audit retention: read the archive's verification key: %w", err)
	}
	// 3) Append the replayable checkpoint event first. If PostgreSQL fails next,
	// projection/retry can reconstruct the row from this deterministic event.
	if err := w.ensureArchivedEvent(ctx, checkpoint, string(signerJWKS)); err != nil {
		return 0, err
	}
	// 4) Seal the logical audit-query boundary. SaveAuditCheckpoint takes the
	// shared backup fence in production, so a full backup includes either the old
	// checkpoint or this one while the complete event source is identical.
	if err := w.sink.SaveAuditCheckpoint(ctx, checkpoint); err != nil {
		return 0, err
	}
	return len(segment), nil
}

// ensureArchivedEvent appends the checkpoint's archived event once. signerJWKS
// is the public key that signed the segment (A234-L1), empty when unknown (a
// recovery). The key is evidence carried with the event, not its identity: a
// retained event matches its checkpoint whatever key it names.
func (w *RetentionWorker) ensureArchivedEvent(ctx context.Context, checkpoint audit.Checkpoint, signerJWKS string) error {
	// C0543: the boundary is named by the tenant's keyed reference, in the
	// payload and in the event ID. The raw stream sequence counts every tenant's
	// events and the tenant reads this event.
	boundaryRef := audit.ArchivedBoundaryRef(checkpoint.TenantID, checkpoint.BoundarySeq)
	if boundaryRef == 0 {
		return errors.New("audit retention: the checkpoint boundary cannot be referenced")
	}
	payload := audit.ArchivedEvent{
		Count:                 checkpoint.RecordCount,
		BoundaryRef:           boundaryRef,
		BoundaryHash:          checkpoint.BoundaryHash,
		ArchiveURI:            checkpoint.ArchiveURI,
		SourceHistoryRetained: true,
		SignerJWKS:            signerJWKS,
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	// An event an older replica appended (raw sequence, version 2) is the same
	// checkpoint under its own identity; look for it first so one checkpoint is
	// never recorded twice across an upgrade.
	legacyDigest := crypto.SHA256Hex([]byte(fmt.Sprintf(
		"%s\x00%d\x00%s\x00%s",
		checkpoint.TenantID,
		checkpoint.BoundarySeq,
		checkpoint.BoundaryHash,
		checkpoint.ArchiveURI,
	)))
	refDigest := crypto.SHA256Hex([]byte(fmt.Sprintf(
		"v3\x00%s\x00%d\x00%s\x00%s",
		checkpoint.TenantID,
		boundaryRef,
		checkpoint.BoundaryHash,
		checkpoint.ArchiveURI,
	)))
	id := "audit-archive-" + refDigest
	for _, candidate := range []string{"audit-archive-" + legacyDigest, id} {
		retained, found, err := w.log.EventByID(ctx, candidate)
		if err != nil {
			return fmt.Errorf("audit retention: find exact archive event: %w", err)
		}
		if !found {
			continue
		}
		var prior audit.ArchivedEvent
		// The identity is the checkpoint, not the key: an event written before
		// archive events named their signing key, or one naming the key the
		// audit key rotated from, still matches (A234-L1).
		priorBoundary, resolved := uint64(0), false
		if retained.TenantID == checkpoint.TenantID && retained.Type == audit.EventTypeArchived &&
			json.Unmarshal(retained.Data, &prior) == nil &&
			(retained.SchemaVersion == audit.ArchivedEventSchemaVersion || retained.SchemaVersion == audit.ArchivedEventRefSchemaVersion) {
			priorBoundary, resolved = prior.Boundary(retained.TenantID, retained.SchemaVersion)
		}
		if !resolved || priorBoundary != checkpoint.BoundarySeq || prior.Count != payload.Count ||
			prior.BoundaryHash != payload.BoundaryHash || prior.ArchiveURI != payload.ArchiveURI ||
			prior.SourceHistoryRetained != payload.SourceHistoryRetained {
			return errors.New("audit retention: retained archive event conflicts with its checkpoint")
		}
		return nil
	}
	if _, err := w.log.Append(ctx, events.Event{
		ID:            id,
		Type:          audit.EventTypeArchived,
		TenantID:      checkpoint.TenantID,
		SchemaVersion: audit.ArchivedEventRefSchemaVersion,
		Data:          data,
	}); err != nil {
		return fmt.Errorf("append archive event: %w", err)
	}
	return nil
}

// signSegment marshals and signs the segment as a continuation audit.Bundle whose
// PrevHash chains it onto the previous archived segment (or genesis).
func (w *RetentionWorker) signSegment(tenantID, prevHash, head string, segment []audit.Record) (string, error) {
	payload, err := w.marshalSegment(tenantID, prevHash, head, segment)
	if err != nil {
		return "", err
	}
	return w.signer.SignArtifact(jose.ArtifactAuditRetention, payload)
}

func (w *RetentionWorker) marshalSegment(tenantID, prevHash, head string, segment []audit.Record) ([]byte, error) {
	return json.Marshal(audit.Bundle{
		TenantID:    tenantID,
		GeneratedAt: w.now().UTC(),
		Query:       audit.Query{TenantID: tenantID},
		Records:     segment,
		Count:       len(segment),
		PrevHash:    prevHash,
		ChainHead:   head,
	})
}
