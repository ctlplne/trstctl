// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// ErrPAMRecordingNotFound means the session has no recording.
var ErrPAMRecordingNotFound = errors.New("store: PAM session recording not found")

// PAMRecording indexes one gateway session's recording (A255).
type PAMRecording struct {
	TenantID, SessionID, GatewayAgentID string
	Status                              string // recording, sealed
	Chunks                              int
	Bytes                               int64
	ChainHead                           string
	StartedAt, LastChunkAt              time.Time
	SealedAt                            *time.Time
	FinalReceived                       bool
	ManifestRef, ManifestSHA256         string
	ManifestSignature                   string
	// LegalHold keeps a sealed recording past retention (A255);
	// DeletedAt marks one whose objects retention removed.
	LegalHold       bool
	LegalHoldReason string
	DeletedAt       *time.Time
}

// PAMRecordingChunk is one stored chunk, in storage order (Ord).
type PAMRecordingChunk struct {
	TenantID, SessionID         string
	Ord, Attempt, Seq           int
	ObjectRef                   string
	SHA256, SealedSHA256, Chain string
	Size                        int
	StoredAt                    time.Time
	// RewrapHeader is the current key-domain envelope header. The signed
	// object and its original sealed digest remain immutable.
	RewrapHeader []byte
}

// ApplyPAMRecordingChunkStoredTx projects pam.session.recording_chunk_stored:
// the chunk row, and the recording row it extends (created by the first
// chunk). Replays are idempotent on the chunk's place.
func (s *Store) ApplyPAMRecordingChunkStoredTx(ctx context.Context, tx pgx.Tx, c PAMRecordingChunk, gatewayAgentID string, final bool) error {
	// A sealed recording's signed manifest lists its chunks; one projected
	// after the seal is not part of it and gets no index row (C0173).
	var sealed bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pam_session_recordings
		WHERE tenant_id = $1::uuid AND session_id = $2::uuid AND status <> 'recording')`, c.TenantID, c.SessionID).Scan(&sealed); err != nil || sealed {
		return err
	}
	tag, err := tx.Exec(ctx, `INSERT INTO pam_session_recording_chunks
	        (tenant_id, session_id, ord, attempt, seq, object_ref, sha256, sealed_sha256, chain, size, stored_at)
	 VALUES ($1::uuid, $2::uuid, $3, $4, $5, $6, $7, $8, $9, $10, $11)
	 ON CONFLICT DO NOTHING`,
		c.TenantID, c.SessionID, c.Ord, c.Attempt, c.Seq, c.ObjectRef, c.SHA256, c.SealedSHA256, c.Chain, c.Size, c.StoredAt)
	if err != nil || tag.RowsAffected() == 0 {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO pam_session_recordings
	        (tenant_id, session_id, gateway_agent_id, status, chunks, bytes, chain_head, started_at, last_chunk_at, final_received)
	 VALUES ($1::uuid, $2::uuid, $3::uuid, 'recording', 1, $4, $5, $6, $6, $7)
	 ON CONFLICT (tenant_id, session_id) DO UPDATE
	    SET chunks = pam_session_recordings.chunks + 1,
	        bytes = pam_session_recordings.bytes + EXCLUDED.bytes,
	        chain_head = EXCLUDED.chain_head,
	        last_chunk_at = EXCLUDED.last_chunk_at,
	        final_received = pam_session_recordings.final_received OR EXCLUDED.final_received
	  WHERE pam_session_recordings.status = 'recording'`,
		c.TenantID, c.SessionID, gatewayAgentID, c.Size, c.Chain, c.StoredAt, final)
	return err
}

// ApplyPAMRecordingSealedTx projects pam.session.recording_sealed.
func (s *Store) ApplyPAMRecordingSealedTx(ctx context.Context, tx pgx.Tx, r PAMRecording) error {
	_, err := tx.Exec(ctx, `UPDATE pam_session_recordings
	    SET status = 'sealed', sealed_at = $3, manifest_ref = $4, manifest_sha256 = $5, manifest_signature = $6
	  WHERE tenant_id = $1::uuid AND session_id = $2::uuid AND status = 'recording'`,
		r.TenantID, r.SessionID, r.SealedAt, r.ManifestRef, r.ManifestSHA256, r.ManifestSignature)
	return err
}

// QueuePAMRecordingIncompleteAlertTx records the alert in the same projection
// transaction as the seal. Replaying a previously projected event queues no
// second external effect; a repeated key must retain exactly the same body.
func (s *Store) QueuePAMRecordingIncompleteAlertTx(ctx context.Context, tx pgx.Tx, tenantID string, alert []byte, key string) error {
	if effectsAlreadyQueued(ctx) {
		return nil
	}
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, "pam-recording-incomplete\x1f"+tenantID+"\x1f"+key); err != nil {
		return fmt.Errorf("store: lock incomplete recording alert: %w", err)
	}
	var destination string
	var existing []byte
	err := tx.QueryRow(ctx, `SELECT destination, payload FROM outbox WHERE tenant_id=$1 AND idempotency_key=$2 ORDER BY id LIMIT 1`,
		tenantID, key).Scan(&destination, &existing)
	if err == nil {
		if destination != "notification.risk" || !bytes.Equal(existing, alert) {
			return fmt.Errorf("%w: incomplete recording alert key is already bound", ErrIdempotencyConflict)
		}
		return nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO outbox (tenant_id, destination, effect_lane, payload, idempotency_key) VALUES ($1, 'notification.risk', 'notification.risk', $2, $3)`,
		tenantID, alert, key); err != nil {
		return fmt.Errorf("store: enqueue incomplete recording alert: %w", err)
	}
	return nil
}

const pamRecordingColumns = `tenant_id::text, session_id::text, gateway_agent_id::text, status, chunks, bytes,
    chain_head, started_at, last_chunk_at, sealed_at, final_received, manifest_ref, manifest_sha256, manifest_signature,
    legal_hold, legal_hold_reason, deleted_at`

func scanPAMRecording(row pgx.Row) (PAMRecording, error) {
	var r PAMRecording
	err := row.Scan(&r.TenantID, &r.SessionID, &r.GatewayAgentID, &r.Status, &r.Chunks, &r.Bytes, &r.ChainHead,
		&r.StartedAt, &r.LastChunkAt, &r.SealedAt, &r.FinalReceived, &r.ManifestRef, &r.ManifestSHA256, &r.ManifestSignature,
		&r.LegalHold, &r.LegalHoldReason, &r.DeletedAt)
	return r, err
}

// GetPAMRecording returns one session's recording index.
func (s *Store) GetPAMRecording(ctx context.Context, tenantID, sessionID string) (PAMRecording, error) {
	var out PAMRecording
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var scanErr error
		out, scanErr = scanPAMRecording(tx.QueryRow(ctx,
			`SELECT `+pamRecordingColumns+` FROM pam_session_recordings WHERE tenant_id = $1::uuid AND session_id = $2::uuid`,
			tenantID, sessionID))
		return scanErr
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return PAMRecording{}, ErrPAMRecordingNotFound
	}
	return out, err
}

// PAMRecordingClosureReported checks the two durable end signals for an open
// recording. Either can arrive while an accepted chunk is waiting for storage.
func (s *Store) PAMRecordingClosureReported(ctx context.Context, tenantID, sessionID string) (bool, error) {
	var reported bool
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT EXISTS (
			SELECT 1 FROM pam_session_recordings r
			WHERE r.tenant_id = $1 AND r.session_id = $2 AND r.status = 'recording'
			  AND (r.final_received OR EXISTS (
				SELECT 1 FROM pam_sessions p
				WHERE p.tenant_id = $1 AND p.id = $2 AND p.gateway_ended_at IS NOT NULL
			  ))
		)`, tenantID, sessionID).Scan(&reported)
	})
	return reported, err
}

// ListPAMRecordingChunks returns a recording's chunks in storage order from
// ord, at most limit.
func (s *Store) ListPAMRecordingChunks(ctx context.Context, tenantID, sessionID string, fromOrd, limit int) ([]PAMRecordingChunk, error) {
	if limit <= 0 || limit > 10000 {
		limit = 10000
	}
	var out []PAMRecordingChunk
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT tenant_id::text, session_id::text, ord, attempt, seq, object_ref, sha256,
		        sealed_sha256, chain, size, stored_at, rewrap_header
		   FROM pam_session_recording_chunks
		  WHERE tenant_id = $1::uuid AND session_id = $2::uuid AND ord >= $3
		  ORDER BY ord LIMIT $4`, tenantID, sessionID, fromOrd, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var c PAMRecordingChunk
			if err := rows.Scan(&c.TenantID, &c.SessionID, &c.Ord, &c.Attempt, &c.Seq, &c.ObjectRef, &c.SHA256,
				&c.SealedSHA256, &c.Chain, &c.Size, &c.StoredAt, &c.RewrapHeader); err != nil {
				return err
			}
			out = append(out, c)
		}
		return rows.Err()
	})
	return out, err
}

// ListPAMRecordingChunksForRewrap pages every object-backed chunk in one
// tenant. The cursor is stable because the recording index is append only.
func (s *Store) ListPAMRecordingChunksForRewrap(ctx context.Context, tenantID, afterSession string, afterOrd, limit int) ([]PAMRecordingChunk, error) {
	if afterSession == "" {
		afterSession = "00000000-0000-0000-0000-000000000000"
	}
	if limit <= 0 || limit > 100 {
		limit = 100
	}
	var out []PAMRecordingChunk
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT c.tenant_id::text, c.session_id::text, c.ord, c.attempt, c.seq, c.object_ref, c.sha256,
		        c.sealed_sha256, c.chain, c.size, c.stored_at, c.rewrap_header
		   FROM pam_session_recording_chunks c
		   LEFT JOIN pam_session_recordings r ON r.tenant_id = c.tenant_id AND r.session_id = c.session_id
		  WHERE c.tenant_id = $1::uuid AND r.deleted_at IS NULL
		    AND (c.session_id, c.ord) > ($2::uuid, $3)
		  ORDER BY c.session_id, c.ord LIMIT $4`, tenantID, afterSession, afterOrd, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var c PAMRecordingChunk
			if err := rows.Scan(&c.TenantID, &c.SessionID, &c.Ord, &c.Attempt, &c.Seq, &c.ObjectRef, &c.SHA256,
				&c.SealedSHA256, &c.Chain, &c.Size, &c.StoredAt, &c.RewrapHeader); err != nil {
				return err
			}
			out = append(out, c)
		}
		return rows.Err()
	})
	return out, err
}

// ApplyPAMRecordingChunkRewrappedTx projects an immutable key-wrap event.
// Sequence fencing prevents a delayed old event from restoring an old wrap.
func (s *Store) ApplyPAMRecordingChunkRewrappedTx(ctx context.Context, tx pgx.Tx,
	tenantID, sessionID string, ord int, originalDigest string, header []byte, sequence uint64) error {
	if len(header) == 0 || len(header) > 131326 || sequence == 0 {
		return errors.New("store: invalid PAM recording rewrap header")
	}
	tag, err := tx.Exec(ctx, `UPDATE pam_session_recording_chunks
	    SET rewrap_header = $1, rewrap_event_sequence = $2
	  WHERE tenant_id = $3::uuid AND session_id = $4::uuid AND ord = $5
	    AND sealed_sha256 = $6 AND rewrap_event_sequence < $2`,
		header, sequence, tenantID, sessionID, ord, originalDigest)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 1 {
		return nil
	}
	var recordedDigest string
	var recordedSequence uint64
	if err := tx.QueryRow(ctx, `SELECT sealed_sha256, rewrap_event_sequence FROM pam_session_recording_chunks
	    WHERE tenant_id = $1::uuid AND session_id = $2::uuid AND ord = $3`, tenantID, sessionID, ord).
		Scan(&recordedDigest, &recordedSequence); err != nil {
		return err
	}
	if recordedDigest != originalDigest || recordedSequence < sequence {
		return errors.New("store: PAM recording rewrap event does not match the signed object index")
	}
	return nil
}

// ListOpenPAMRecordings lists recordings still open whose last chunk is
// older than before, across tenants, for the worker that seals recordings
// whose gateway never sent its final chunk.
func (s *Store) ListOpenPAMRecordings(ctx context.Context, before time.Time, limit int) ([]PAMRecording, error) {
	return s.ListOpenPAMRecordingsSkipping(ctx, before, limit, nil)
}

// ListOpenPAMRecordingsSkipping is ListOpenPAMRecordings without the sessions
// in skip: the worker passes the ones whose seal just failed, so rows that
// keep failing cannot hold the window and starve the rest (C0503).
func (s *Store) ListOpenPAMRecordingsSkipping(ctx context.Context, before time.Time, limit int, skip []string) ([]PAMRecording, error) {
	if skip == nil {
		skip = []string{}
	}
	if limit <= 0 || limit > 200 {
		limit = 200
	}
	// C0527: tenants are interleaved, so one tenant's open recordings do not
	// hold another tenant's orphaned recording out of the window.
	rows, err := s.pool.Query(ctx,
		//trstctl:system-query — cross-tenant system worker: the PAM expiry worker finds recordings left open past their session; it reads index metadata only, and each seal is decided and recorded under the owning tenant's RLS context.
		`SELECT `+pamRecordingColumns+` FROM (
		   SELECT r.*, row_number() OVER (PARTITION BY r.tenant_id ORDER BY r.last_chunk_at, r.session_id) AS tenant_rank
		     FROM pam_session_recordings r
		    WHERE r.status = 'recording' AND r.last_chunk_at < $1
		      AND r.session_id::text <> ALL($3::text[])) ranked
		  ORDER BY tenant_rank, last_chunk_at, tenant_id, session_id LIMIT $2`, before.UTC(), limit, skip)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PAMRecording
	for rows.Next() {
		r, err := scanPAMRecording(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// GetGatewayJobForRecording returns a gateway session job this agent claimed
// at this attempt and has not reported. A recalled or lapsed claim still
// qualifies: its gateway flushes the session's last recording chunks before it
// reports. A newer claim (another attempt) does not.
func (s *Store) GetGatewayJobForRecording(ctx context.Context, tenantID, agentID string, jobID int64, attempt int, destinations ...string) (AgentJobForRedemption, bool, error) {
	var out AgentJobForRedemption
	found := false
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		scanErr := tx.QueryRow(ctx,
			`SELECT destination, idempotency_key, payload, claim_attempts, COALESCE(required_agent_id::text, '')
			   FROM outbox
			  WHERE tenant_id = $1 AND id = $2
			    AND claimed_by_agent_id = $3::uuid
			    AND claim_attempts = $4
			    AND destination = ANY($5)
			    AND claim_completed_at IS NULL`,
			tenantID, jobID, agentID, attempt, destinations).
			Scan(&out.Destination, &out.IdempotencyKey, &out.Payload, &out.ClaimAttempts, &out.RequiredAgentID)
		if errors.Is(scanErr, pgx.ErrNoRows) {
			return nil
		}
		if scanErr != nil {
			return scanErr
		}
		found = true
		return nil
	})
	return out, found, err
}

// ApplyPAMRecordingLegalHoldTx projects pam.session.recording_legal_hold. The
// release of the flag ends every hold: it is written when the last one ended,
// and by a program from before holds were rows.
func (s *Store) ApplyPAMRecordingLegalHoldTx(ctx context.Context, tx pgx.Tx, tenantID, sessionID string, hold bool, reason string) error {
	if !hold {
		if _, err := tx.Exec(ctx, `DELETE FROM pam_recording_holds WHERE tenant_id = $1::uuid AND session_id = $2::uuid`, tenantID, sessionID); err != nil {
			return err
		}
	}
	_, err := tx.Exec(ctx, `UPDATE pam_session_recordings SET legal_hold = $3, legal_hold_reason = $4
	  WHERE tenant_id = $1::uuid AND session_id = $2::uuid AND status <> 'deleted'`, tenantID, sessionID, hold, reason)
	return err
}

// ApplyPAMRecordingDeletedTx projects pam.session.recording_deleted: the
// objects are gone, the index (with its manifest digest) stays.
func (s *Store) ApplyPAMRecordingDeletedTx(ctx context.Context, tx pgx.Tx, tenantID, sessionID string, at time.Time) error {
	_, err := tx.Exec(ctx, `UPDATE pam_session_recordings SET status = 'deleted', deleted_at = coalesce(deleted_at, $3)
	  WHERE tenant_id = $1::uuid AND session_id = $2::uuid AND status = 'sealed' AND NOT legal_hold`, tenantID, sessionID, at)
	return err
}

// ListExpiredPAMRecordings lists sealed recordings sealed before cutoff and
// not on legal hold, across tenants, for the retention worker.
func (s *Store) ListExpiredPAMRecordings(ctx context.Context, cutoff time.Time, limit int) ([]PAMRecording, error) {
	if limit <= 0 || limit > 200 {
		limit = 200
	}
	rows, err := s.pool.Query(ctx,
		//trstctl:system-query — cross-tenant system worker: recording retention finds sealed recordings past their window; it reads index metadata only, and each deletion is decided and recorded under the owning tenant's RLS context.
		`SELECT `+pamRecordingColumns+` FROM pam_session_recordings
		  WHERE status = 'sealed' AND NOT legal_hold AND sealed_at < $1
		  ORDER BY sealed_at, tenant_id, session_id LIMIT $2`, cutoff.UTC(), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PAMRecording
	for rows.Next() {
		r, err := scanPAMRecording(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
