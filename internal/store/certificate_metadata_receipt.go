// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/eventspec"
)

// CertificateMetadataEventAppliedTx checks exact execution, not a maximum
// sequence. Callers hold the metadata fence when making a write decision.
// The digest binds the entire immutable envelope, including schema and actor.
func (s *Store) CertificateMetadataEventAppliedTx(ctx context.Context, tx pgx.Tx, e eventspec.Event) (bool, error) {
	if e.Sequence == 0 {
		return false, nil
	}
	if e.Sequence > math.MaxInt64 || e.ID == "" {
		return false, errors.New("store: invalid certificate metadata event identity")
	}
	digest, err := certificateMetadataEventDigest(e)
	if err != nil {
		return false, err
	}
	rows, err := tx.Query(ctx, certificateMetadataEventAppliedSQL, e.TenantID, int64(e.Sequence), e.ID)
	if err != nil {
		return false, err
	}
	return scanCertificateMetadataEventApplied(rows, e.ID, digest)
}

const certificateMetadataEventAppliedSQL = `SELECT event_id,event_digest FROM certificate_metadata_receipts
		WHERE tenant_id=$1 AND (event_sequence=$2 OR event_id=$3)`

func scanCertificateMetadataEventApplied(rows pgx.Rows, eventID, digest string) (done bool, err error) {
	defer rows.Close()
	for rows.Next() {
		var id, retainedDigest string
		if err := rows.Scan(&id, &retainedDigest); err != nil {
			return false, err
		}
		if id != eventID || retainedDigest != digest {
			return false, fmt.Errorf("%w: certificate metadata event differs from its completed envelope", ErrIdempotencyConflict)
		}
		done = true
	}
	return done, rows.Err()
}

// LegacyManagedCAInventoryEventProjected verifies the exact immutable receipt
// and its inventory bit under tenant RLS. Missing receipts belong to an older
// responder-only projector and require replay from retained event authority.
func (s *Store) LegacyManagedCAInventoryEventProjected(ctx context.Context, e eventspec.Event) (bool, error) {
	if e.ID == "" || e.Sequence == 0 {
		return false, errors.New("store: invalid legacy managed CA event identity")
	}
	digest, err := certificateMetadataEventDigest(e)
	if err != nil {
		return false, err
	}
	var projected bool
	err = s.WithTenant(ctx, e.TenantID, func(tx pgx.Tx) error {
		var retainedDigest string
		err := tx.QueryRow(ctx, `SELECT event_digest,legacy_inventory_projected
			FROM certificate_metadata_receipts WHERE tenant_id=$1 AND event_id=$2`, e.TenantID, e.ID).
			Scan(&retainedDigest, &projected)
		if errors.Is(err, pgx.ErrNoRows) {
			projected = false
			return nil
		}
		if err != nil {
			return err
		}
		if retainedDigest != digest {
			return fmt.Errorf("%w: legacy managed CA receipt differs from retained envelope", ErrIdempotencyConflict)
		}
		return nil
	})
	return projected, err
}

// CertificateMetadataReceiptBatchLimit bounds a recovery receipt read. The
// caller still verifies every envelope; neither a high watermark nor a current
// certificate row can stand in for an exact completion receipt.
const CertificateMetadataReceiptBatchLimit = 128

// CertificateMetadataEventsAppliedTx checks a bounded page in one SQL read.
// Callers hold the tenant metadata and privacy fences for the entire recovery.
// Results preserve input order, including duplicate immutable events retained
// at later physical sequences after the log's finite deduplication window.
func (s *Store) CertificateMetadataEventsAppliedTx(ctx context.Context, tx pgx.Tx, tenantID string, page []eventspec.Event) ([]bool, error) {
	if len(page) > CertificateMetadataReceiptBatchLimit {
		return nil, errors.New("store: certificate metadata receipt batch exceeds limit")
	}
	done := make([]bool, len(page))
	if len(page) == 0 {
		return done, nil
	}
	tenant, err := uuid.Parse(tenantID)
	if err != nil {
		return nil, err
	}
	sequences := make([]int64, 0, len(page))
	ids := make([]string, 0, len(page))
	digests := make([]string, len(page))
	digester := newCertificateMetadataDigester()
	for i, e := range page {
		eventTenant, err := uuid.Parse(e.TenantID)
		if err != nil || eventTenant != tenant {
			return nil, errors.New("store: certificate metadata receipt batch contains another tenant")
		}
		if e.Sequence == 0 {
			continue
		}
		if e.Sequence > math.MaxInt64 || e.ID == "" {
			return nil, errors.New("store: invalid certificate metadata event identity")
		}
		digests[i], err = digester.digest(e)
		if err != nil {
			return nil, err
		}
		sequences = append(sequences, int64(e.Sequence))
		ids = append(ids, e.ID)
	}
	if len(sequences) == 0 {
		return done, nil
	}
	rows, err := tx.Query(ctx, `SELECT event_sequence,event_id,event_digest FROM certificate_metadata_receipts
		WHERE tenant_id=$1 AND (event_sequence=ANY($2::bigint[]) OR event_id=ANY($3::text[]))`, tenantID, sequences, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	type receipt struct{ id, digest string }
	bySequence := make(map[uint64]receipt, len(page))
	byID := make(map[string]receipt, len(page))
	for rows.Next() {
		var sequence int64
		var r receipt
		if err := rows.Scan(&sequence, &r.id, &r.digest); err != nil {
			return nil, err
		}
		if sequence <= 0 {
			return nil, errors.New("store: invalid certificate metadata receipt sequence")
		}
		bySequence[uint64(sequence)] = r
		byID[r.id] = r
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i, e := range page {
		if e.Sequence == 0 {
			continue
		}
		sequenceReceipt, hasSequence := bySequence[e.Sequence]
		idReceipt, hasID := byID[e.ID]
		if (hasSequence && (sequenceReceipt.id != e.ID || sequenceReceipt.digest != digests[i])) ||
			(hasID && idReceipt.digest != digests[i]) {
			return nil, fmt.Errorf("%w: certificate metadata event differs from its completed envelope", ErrIdempotencyConflict)
		}
		done[i] = hasSequence || hasID
	}
	return done, nil
}

func certificateMetadataEventDigest(e eventspec.Event) (string, error) {
	e, err := canonicalCertificateMetadataEvent(e)
	if err != nil {
		return "", err
	}
	raw, err := json.Marshal(e)
	if err != nil {
		return "", err
	}
	return crypto.SHA256Hex(raw), nil
}

// Recovery verifies many existing receipts in one bounded page. Reuse the
// encoded-envelope buffer instead of allocating a full second payload for
// every historical event. The bytes hashed are still exactly json.Marshal's
// existing receipt format; Encoder adds one final newline, which is excluded.
type certificateMetadataDigester struct {
	buffer  bytes.Buffer
	encoder *json.Encoder
}

func newCertificateMetadataDigester() *certificateMetadataDigester {
	d := &certificateMetadataDigester{}
	d.encoder = json.NewEncoder(&d.buffer)
	return d
}

func (d *certificateMetadataDigester) digest(e eventspec.Event) (string, error) {
	e, err := canonicalCertificateMetadataEvent(e)
	if err != nil {
		return "", err
	}
	d.buffer.Reset()
	if err := d.encoder.Encode(e); err != nil {
		return "", err
	}
	raw := d.buffer.Bytes()
	return crypto.SHA256Hex(raw[:len(raw)-1]), nil
}

func canonicalCertificateMetadataEvent(e eventspec.Event) (eventspec.Event, error) {
	tenant, err := uuid.Parse(e.TenantID)
	if err != nil {
		return eventspec.Event{}, err
	}
	e.TenantID = tenant.String()
	e.Time = e.Time.UTC()
	// JetStream's finite dedupe window permits the same immutable envelope at
	// another physical sequence. EventByID defines that as the same command.
	// The receipt keeps the first completed sequence, not a second execution.
	e.Sequence = 0
	if e.SchemaVersion == 0 {
		e.SchemaVersion = eventspec.DefaultSchemaVersion
	}
	return e, nil
}

// WithCertificateMetadataEventTx covers the whole dependent event, including
// decision reads and zero-row branches. A receipt commits atomically with every
// effect; a rolled-back event leaves no receipt. An unknown older event must
// rebuild in source order, never be reinterpreted against newer SQL state.
func (s *Store) WithCertificateMetadataEventTx(ctx context.Context, tx pgx.Tx, e eventspec.Event, apply func() error, summarize func() (CertificateIssuanceReceipt, error)) error {
	if e.Sequence > math.MaxInt64 {
		return errors.New("store: certificate metadata sequence exceeds PostgreSQL bigint")
	}
	if e.Sequence == 0 {
		if err := s.LockCertificateMetadataOrderTx(ctx, tx, e.TenantID); err != nil {
			return err
		}
		return apply()
	}
	digest, err := certificateMetadataEventDigest(e)
	if err != nil {
		return err
	}
	if e.ID == "" {
		return errors.New("store: invalid certificate metadata event identity")
	}
	// The fence, then the two reads with a snapshot taken under it, in one round trip.
	var done bool
	var latest int64
	var unknown bool
	batch := &pgx.Batch{}
	batch.Queue(certificateMetadataOrderLockSQL, e.TenantID)
	batch.Queue(certificateMetadataEventAppliedSQL, e.TenantID, int64(e.Sequence), e.ID)
	batch.Queue(`SELECT latest_sequence,unknown_write FROM certificate_metadata_watermarks WHERE tenant_id=$1`, e.TenantID)
	if err := runTxBatch(ctx, tx, batch, func(results pgx.BatchResults) error {
		if _, err := results.Exec(); err != nil {
			return err
		}
		rows, err := results.Query()
		if err != nil {
			return err
		}
		if done, err = scanCertificateMetadataEventApplied(rows, e.ID, digest); err != nil {
			return err
		}
		if err := results.QueryRow().Scan(&latest, &unknown); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		return nil
	}); err != nil {
		return err
	}
	if done {
		return nil
	}
	if unknown || latest < 0 || uint64(latest) > e.Sequence {
		return fmt.Errorf("%w: missing certificate metadata event %d follows statement %d (unknown=%t)", ErrCertificateRecordingRebuildRequired, e.Sequence, latest, unknown)
	}
	if err := apply(); err != nil {
		return err
	}
	summary, err := summarize()
	if err != nil {
		return err
	}
	batch = &pgx.Batch{}
	batch.Queue(`INSERT INTO certificate_metadata_receipts
		(tenant_id,event_sequence,event_id,event_digest,issuance_status,issuance_fingerprint,issuance_time,legacy_inventory_projected,
		 issuance_key_digest,evidence_fingerprint)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, e.TenantID, int64(e.Sequence), e.ID, digest,
		summary.Status, summary.Fingerprint, summary.Time, summary.LegacyInventoryProjected,
		summary.IssuanceKeyDigest, summary.EvidenceFingerprint)
	batch.Queue(`INSERT INTO certificate_metadata_watermarks(tenant_id,latest_sequence,unknown_write) VALUES($1,$2,false)
		ON CONFLICT(tenant_id) DO UPDATE SET latest_sequence=greatest(certificate_metadata_watermarks.latest_sequence,excluded.latest_sequence)`, e.TenantID, int64(e.Sequence))
	return tx.SendBatch(ctx, batch).Close()
}
