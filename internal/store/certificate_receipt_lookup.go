// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"math"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/eventspec"
)

// CertificateReceiptCoverage says how far a tenant's completion receipts answer
// a question about its certificate history.
type CertificateReceiptCoverage struct {
	// VerifiedThrough: every certificate metadata event of the tenant at or
	// below it has a receipt. Events above it must be read from the log.
	VerifiedThrough uint64
	// Unfilled: a receipt does not yet name what lookups search by, so no
	// lookup may rely on the receipts.
	Unfilled bool
	// ResponderHistoryKnown is false when the tenant may hold responder mints
	// from before receipts were written for them.
	ResponderHistoryKnown bool
}

const certificateReceiptCoverageColumns = `
	EXISTS (SELECT 1 FROM certificate_metadata_receipts WHERE tenant_id=$1 AND issuance_key_digest IS NULL),
	COALESCE((SELECT least(recovered_through, recheck_from-1) FROM certificate_metadata_watermarks WHERE tenant_id=$1),0),
	COALESCE((SELECT responder_issuance_history_known FROM tenants WHERE tenant_id=$1),false)`

func scanCertificateReceiptCoverage(row pgx.Row, leading ...any) (CertificateReceiptCoverage, error) {
	var c CertificateReceiptCoverage
	var through int64
	if err := row.Scan(append(leading, &c.Unfilled, &through, &c.ResponderHistoryKnown)...); err != nil {
		return CertificateReceiptCoverage{}, err
	}
	if through < 0 {
		return CertificateReceiptCoverage{}, errors.New("store: invalid certificate recording recovery state")
	}
	c.VerifiedThrough = uint64(through)
	return c, nil
}

// CertificateReceiptCoverage reads the tenant's coverage. Read it before the
// receipts: what commits in between is then either visible as a receipt or lies
// above VerifiedThrough.
func (s *Store) CertificateReceiptCoverage(ctx context.Context, tenantID string) (CertificateReceiptCoverage, error) {
	var c CertificateReceiptCoverage
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) (err error) {
		c, err = scanCertificateReceiptCoverage(tx.QueryRow(ctx, `SELECT `+certificateReceiptCoverageColumns, tenantID))
		return err
	})
	return c, err
}

// CertificateIssuanceKeyRecorded reports whether a receipt names this digest of
// an issuance key, and the coverage, in one statement so that both see the same
// committed state.
func (s *Store) CertificateIssuanceKeyRecorded(ctx context.Context, tenantID, keyDigest string) (bool, CertificateReceiptCoverage, error) {
	var recorded bool
	var c CertificateReceiptCoverage
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) (err error) {
		c, err = scanCertificateReceiptCoverage(tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM certificate_metadata_receipts
			WHERE tenant_id=$1 AND issuance_key_digest=$2 AND issuance_key_digest <> ''),`+certificateReceiptCoverageColumns,
			tenantID, keyDigest), &recorded)
		return err
	})
	return recorded, c, err
}

// CertificateReceiptPosition is where a receipted event sits in the log.
type CertificateReceiptPosition struct {
	Sequence uint64
	EventID  string
}

// storedSequence is a log position as PostgreSQL keeps it.
func storedSequence(sequence uint64) int64 {
	return int64(min(sequence, math.MaxInt64)) // #nosec G115 -- held to the column's range right here (CWE-190)
}

// CertificateEvidencePositions lists, in source order, the receipted events at
// or below through whose evidence names one of the fingerprints.
func (s *Store) CertificateEvidencePositions(ctx context.Context, tenantID string, fingerprints []string, through uint64) ([]CertificateReceiptPosition, error) {
	var out []CertificateReceiptPosition
	err := s.tenantQuery(ctx, tenantID, `SELECT event_sequence,event_id FROM certificate_metadata_receipts
		WHERE tenant_id=$1 AND evidence_fingerprint=ANY($2::text[]) AND evidence_fingerprint <> '' AND event_sequence<=$3
		ORDER BY event_sequence`, []any{tenantID, fingerprints, storedSequence(through)}, func(rows pgx.Rows) error {
		for rows.Next() {
			var sequence int64
			var p CertificateReceiptPosition
			if err := rows.Scan(&sequence, &p.EventID); err != nil {
				return err
			}
			p.Sequence = uint64(max(sequence, 0))
			out = append(out, p)
		}
		return rows.Err()
	})
	return out, err
}

// UnfilledCertificateReceipts lists up to one batch of receipts, in source
// order, that still lack their lookup fields, up to the log head through.
func (s *Store) UnfilledCertificateReceipts(ctx context.Context, tenantID string, through uint64) ([]CertificateReceiptPosition, error) {
	var out []CertificateReceiptPosition
	err := s.tenantQuery(ctx, tenantID, `SELECT event_sequence,event_id FROM certificate_metadata_receipts
		WHERE tenant_id=$1 AND issuance_key_digest IS NULL AND event_sequence<=$2
		ORDER BY event_sequence LIMIT $3`, []any{tenantID, storedSequence(through), CertificateMetadataReceiptBatchLimit}, func(rows pgx.Rows) error {
		for rows.Next() {
			var sequence int64
			var p CertificateReceiptPosition
			if err := rows.Scan(&sequence, &p.EventID); err != nil {
				return err
			}
			p.Sequence = uint64(max(sequence, 0))
			out = append(out, p)
		}
		return rows.Err()
	})
	return out, err
}

// CertificateReceiptFill is the lookup fields of one retained event.
type CertificateReceiptFill struct {
	Event               eventspec.Event
	IssuanceKeyDigest   string
	EvidenceFingerprint string
}

// FillCertificateReceipts completes one batch. Each event must still match the
// digest of its receipt. A listed position without an event is one whose
// retained history holds no lookup field: it is filled as empty, which is what
// a read of the history would find.
func (s *Store) FillCertificateReceipts(ctx context.Context, tenantID string, batch []CertificateReceiptPosition, fills []CertificateReceiptFill) error {
	page := make([]eventspec.Event, len(fills))
	for i, fill := range fills {
		page[i] = fill.Event
	}
	return s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		if err := s.LockCertificateMetadataOrderTx(ctx, tx, tenantID); err != nil {
			return err
		}
		done, err := s.CertificateMetadataEventsAppliedTx(ctx, tx, tenantID, page)
		if err != nil {
			return err
		}
		updates := &pgx.Batch{}
		const update = `UPDATE certificate_metadata_receipts SET issuance_key_digest=$4,evidence_fingerprint=$5
			WHERE tenant_id=$1 AND event_sequence=$2 AND event_id=$3 AND issuance_key_digest IS NULL`
		filled := make(map[uint64]bool, len(fills))
		for i, fill := range fills {
			if !done[i] {
				continue
			}
			filled[fill.Event.Sequence] = true
			updates.Queue(update, tenantID, storedSequence(fill.Event.Sequence), fill.Event.ID, fill.IssuanceKeyDigest, fill.EvidenceFingerprint)
		}
		for _, p := range batch {
			if !filled[p.Sequence] {
				updates.Queue(update, tenantID, storedSequence(p.Sequence), p.EventID, "", "")
			}
		}
		return tx.SendBatch(ctx, updates).Close()
	})
}

// CertificateRecoveryPointLags reports whether the tenant has applied certificate
// events more than lag source positions past its verified point.
func (s *Store) CertificateRecoveryPointLags(ctx context.Context, tenantID string, lag uint64) (bool, error) {
	var lags bool
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM certificate_metadata_watermarks
			WHERE tenant_id=$1 AND latest_sequence - least(recovered_through, recheck_from-1) > $2)`,
			tenantID, storedSequence(lag)).Scan(&lags)
	})
	return lags, err
}
