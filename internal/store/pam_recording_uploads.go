// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// A278 part 3: recording chunks are staged, with their outbox entry, in one
// transaction; the outbox worker writes each sealed object in order and
// removes the staged row once the chunk's stored event is projected.

// ErrPAMRecordingUploadNotFound is a staged chunk that was already stored (or
// never staged).
var ErrPAMRecordingUploadNotFound = errors.New("store: PAM recording upload not found")

// PAMRecordingUpload is one accepted, not yet stored, recording chunk: its
// place (ord), its chain value and its sealed bytes.
type PAMRecordingUpload struct {
	TenantID, SessionID         string
	Attempt, Seq, Ord           int
	GatewayAgentID              string
	SHA256, SealedSHA256, Chain string
	Size                        int
	Final                       bool
	Sealed                      []byte
	StagedAt                    time.Time
}

// LockPAMRecordingSessionTx serializes one session's chunk acceptance, so its
// places and chain are assigned in order.
func LockPAMRecordingSessionTx(ctx context.Context, tx pgx.Tx, tenantID, sessionID string) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, "pam-recording-upload\x1f"+tenantID+"\x1f"+sessionID)
	return err
}

// ListPAMRecordingChunksTx is ListPAMRecordingChunks inside the caller's
// tenant transaction.
func (s *Store) ListPAMRecordingChunksTx(ctx context.Context, tx pgx.Tx, tenantID, sessionID string) ([]PAMRecordingChunk, error) {
	rows, err := tx.Query(ctx, `SELECT tenant_id::text, session_id::text, ord, attempt, seq, object_ref, sha256,
	        sealed_sha256, chain, size, stored_at
	   FROM pam_session_recording_chunks
	  WHERE tenant_id = $1::uuid AND session_id = $2::uuid ORDER BY ord`, tenantID, sessionID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PAMRecordingChunk
	for rows.Next() {
		var c PAMRecordingChunk
		if err := rows.Scan(&c.TenantID, &c.SessionID, &c.Ord, &c.Attempt, &c.Seq, &c.ObjectRef, &c.SHA256,
			&c.SealedSHA256, &c.Chain, &c.Size, &c.StoredAt); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

const pamRecordingUploadMeta = `tenant_id::text, session_id::text, attempt, seq, ord, gateway_agent_id::text, sha256, sealed_sha256, chain, size, final, staged_at`

func scanPAMRecordingUploadMeta(row pgx.Row) (PAMRecordingUpload, error) {
	var u PAMRecordingUpload
	err := row.Scan(&u.TenantID, &u.SessionID, &u.Attempt, &u.Seq, &u.Ord, &u.GatewayAgentID, &u.SHA256, &u.SealedSHA256, &u.Chain, &u.Size, &u.Final, &u.StagedAt)
	return u, err
}

// ListPAMRecordingUploadsTx lists a session's staged chunks by place, without
// their sealed bytes.
func (s *Store) ListPAMRecordingUploadsTx(ctx context.Context, tx pgx.Tx, tenantID, sessionID string) ([]PAMRecordingUpload, error) {
	rows, err := tx.Query(ctx, `SELECT `+pamRecordingUploadMeta+` FROM pam_recording_uploads
		WHERE tenant_id = $1::uuid AND session_id = $2::uuid ORDER BY ord`, tenantID, sessionID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PAMRecordingUpload
	for rows.Next() {
		u, err := scanPAMRecordingUploadMeta(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// ListPAMRecordingUploadsForRewrap pages staged object metadata so a key
// operation can refuse an object written before its stored event was projected.
func (s *Store) ListPAMRecordingUploadsForRewrap(ctx context.Context, tenantID, afterSession string, afterOrd, limit int) ([]PAMRecordingUpload, error) {
	if afterSession == "" {
		afterSession = "00000000-0000-0000-0000-000000000000"
	}
	if limit <= 0 || limit > 100 {
		limit = 100
	}
	var out []PAMRecordingUpload
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+pamRecordingUploadMeta+` FROM pam_recording_uploads
		    WHERE tenant_id = $1::uuid AND (session_id, ord) > ($2::uuid, $3)
		    ORDER BY session_id, ord LIMIT $4`, tenantID, afterSession, afterOrd, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			u, err := scanPAMRecordingUploadMeta(rows)
			if err != nil {
				return err
			}
			out = append(out, u)
		}
		return rows.Err()
	})
	return out, err
}

// PAMRecordingStagedBytesTx is how many sealed bytes wait for the object
// store, for one session and for its whole tenant.
func (s *Store) PAMRecordingStagedBytesTx(ctx context.Context, tx pgx.Tx, tenantID, sessionID string) (session, tenant int64, err error) {
	err = tx.QueryRow(ctx, `SELECT COALESCE(sum(octet_length(sealed)) FILTER (WHERE session_id = $2::uuid), 0),
	        COALESCE(sum(octet_length(sealed)), 0)
	   FROM pam_recording_uploads WHERE tenant_id = $1::uuid`, tenantID, sessionID).Scan(&session, &tenant)
	return session, tenant, err
}

// InsertPAMRecordingUploadTx stages one accepted chunk.
func (s *Store) InsertPAMRecordingUploadTx(ctx context.Context, tx pgx.Tx, u PAMRecordingUpload) error {
	_, err := tx.Exec(ctx, `INSERT INTO pam_recording_uploads
	        (tenant_id, session_id, attempt, seq, ord, gateway_agent_id, sha256, sealed_sha256, chain, size, final, sealed, staged_at)
	 VALUES ($1::uuid, $2::uuid, $3, $4, $5, $6::uuid, $7, $8, $9, $10, $11, $12, $13)`,
		u.TenantID, u.SessionID, u.Attempt, u.Seq, u.Ord, u.GatewayAgentID, u.SHA256, u.SealedSHA256, u.Chain, u.Size, u.Final, u.Sealed, u.StagedAt.UTC())
	return err
}

// GetPAMRecordingUpload returns one staged chunk with its sealed bytes.
func (s *Store) GetPAMRecordingUpload(ctx context.Context, tenantID, sessionID string, attempt, seq int) (PAMRecordingUpload, error) {
	var u PAMRecordingUpload
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		row := tx.QueryRow(ctx, `SELECT `+pamRecordingUploadMeta+`, sealed FROM pam_recording_uploads
			WHERE tenant_id = $1::uuid AND session_id = $2::uuid AND attempt = $3 AND seq = $4`, tenantID, sessionID, attempt, seq)
		return row.Scan(&u.TenantID, &u.SessionID, &u.Attempt, &u.Seq, &u.Ord, &u.GatewayAgentID, &u.SHA256, &u.SealedSHA256, &u.Chain, &u.Size, &u.Final, &u.StagedAt, &u.Sealed)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return PAMRecordingUpload{}, ErrPAMRecordingUploadNotFound
	}
	return u, err
}

// LowestPAMRecordingUploadOrd is the place of a session's earliest staged
// chunk, which must be stored before any later one.
func (s *Store) LowestPAMRecordingUploadOrd(ctx context.Context, tenantID, sessionID string) (int, bool, error) {
	var ord *int
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT min(ord) FROM pam_recording_uploads WHERE tenant_id = $1::uuid AND session_id = $2::uuid`,
			tenantID, sessionID).Scan(&ord)
	})
	if err != nil || ord == nil {
		return 0, false, err
	}
	return *ord, true, nil
}

// DeletePAMRecordingUpload removes a stored chunk's staged row.
func (s *Store) DeletePAMRecordingUpload(ctx context.Context, tenantID, sessionID string, attempt, seq int) error {
	return s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM pam_recording_uploads WHERE tenant_id = $1::uuid AND session_id = $2::uuid AND attempt = $3 AND seq = $4`,
			tenantID, sessionID, attempt, seq)
		return err
	})
}

// HasPAMRecordingUploads reports whether a session still has chunks waiting
// for the object store; its recording is not sealed until it has none.
func (s *Store) HasPAMRecordingUploads(ctx context.Context, tenantID, sessionID string) (bool, error) {
	var staged bool
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pam_recording_uploads WHERE tenant_id = $1::uuid AND session_id = $2::uuid)`,
			tenantID, sessionID).Scan(&staged)
	})
	return staged, err
}

// CountPAMRecordingUploads is how many of a session's chunks wait for the
// object store.
func (s *Store) CountPAMRecordingUploads(ctx context.Context, tenantID, sessionID string) (int, error) {
	var n int
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM pam_recording_uploads WHERE tenant_id = $1::uuid AND session_id = $2::uuid`,
			tenantID, sessionID).Scan(&n)
	})
	return n, err
}

// PAMRecordingPlace is what placing a session's next recording chunk needs,
// read with a fixed number of indexed lookups however long the recording is
// (C0173): the stored totals come from the recording row, the staged ones
// from the bounded staging table.
type PAMRecordingPlace struct {
	// Sealed means the recording takes no more chunks.
	Sealed       bool
	StoredChunks int
	StoredBytes  int64
	StoredHead   string
	// StagedCount, StagedMinOrd and StagedMaxOrd describe the chunks waiting
	// for the object store; StagedHead is the chain value at StagedMaxOrd.
	StagedCount, StagedMinOrd, StagedMaxOrd int
	StagedBytes                             int64
	StagedHead                              string
	// Conflicts counts places whose stored and staged copies differ.
	Conflicts int
	// Known is set when the chunk's attempt and sequence were accepted
	// already, with KnownSHA256 its plaintext digest.
	Known       bool
	KnownSHA256 string
	// NextSeq is the attempt's next sequence number.
	NextSeq int
}

// PAMRecordingPlaceTx reads a session's recording place inside the caller's
// tenant transaction, which holds the session's recording lock.
func (s *Store) PAMRecordingPlaceTx(ctx context.Context, tx pgx.Tx, tenantID, sessionID string, attempt, seq int) (PAMRecordingPlace, error) {
	var p PAMRecordingPlace
	var status string
	err := tx.QueryRow(ctx, `SELECT status, chunks, bytes, chain_head FROM pam_session_recordings
		WHERE tenant_id = $1::uuid AND session_id = $2::uuid`, tenantID, sessionID).
		Scan(&status, &p.StoredChunks, &p.StoredBytes, &p.StoredHead)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return PAMRecordingPlace{}, err
	}
	p.Sealed = err == nil && status != "recording"
	if err := tx.QueryRow(ctx, `SELECT count(*), COALESCE(min(ord), 0), COALESCE(max(ord), -1), COALESCE(sum(size), 0)
		   FROM pam_recording_uploads WHERE tenant_id = $1::uuid AND session_id = $2::uuid`, tenantID, sessionID).
		Scan(&p.StagedCount, &p.StagedMinOrd, &p.StagedMaxOrd, &p.StagedBytes); err != nil {
		return PAMRecordingPlace{}, err
	}
	if p.StagedCount > 0 {
		if err := tx.QueryRow(ctx, `SELECT chain FROM pam_recording_uploads
			WHERE tenant_id = $1::uuid AND session_id = $2::uuid AND ord = $3`, tenantID, sessionID, p.StagedMaxOrd).Scan(&p.StagedHead); err != nil {
			return PAMRecordingPlace{}, err
		}
		// A stored projection can be visible before its staged row is removed;
		// both must describe the same chunk.
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM pam_recording_uploads u
			   JOIN pam_session_recording_chunks c
			     ON c.tenant_id = u.tenant_id AND c.session_id = u.session_id AND c.ord = u.ord
			  WHERE u.tenant_id = $1::uuid AND u.session_id = $2::uuid
			    AND (u.attempt, u.seq, u.size, u.sha256, u.sealed_sha256, u.chain)
			        IS DISTINCT FROM (c.attempt, c.seq, c.size, c.sha256, c.sealed_sha256, c.chain)`, tenantID, sessionID).Scan(&p.Conflicts); err != nil {
			return PAMRecordingPlace{}, err
		}
	}
	err = tx.QueryRow(ctx, `SELECT sha256 FROM (
		    SELECT sha256 FROM pam_session_recording_chunks
		     WHERE tenant_id = $1::uuid AND session_id = $2::uuid AND attempt = $3 AND seq = $4
		    UNION ALL
		    SELECT sha256 FROM pam_recording_uploads
		     WHERE tenant_id = $1::uuid AND session_id = $2::uuid AND attempt = $3 AND seq = $4) known LIMIT 1`,
		tenantID, sessionID, attempt, seq).Scan(&p.KnownSHA256)
	switch {
	case err == nil:
		p.Known = true
	case !errors.Is(err, pgx.ErrNoRows):
		return PAMRecordingPlace{}, err
	}
	if err := tx.QueryRow(ctx, `SELECT COALESCE(max(top), -1) + 1 FROM (
		    SELECT max(seq) AS top FROM pam_session_recording_chunks
		     WHERE tenant_id = $1::uuid AND session_id = $2::uuid AND attempt = $3
		    UNION ALL
		    SELECT max(seq) FROM pam_recording_uploads
		     WHERE tenant_id = $1::uuid AND session_id = $2::uuid AND attempt = $3) tops`,
		tenantID, sessionID, attempt).Scan(&p.NextSeq); err != nil {
		return PAMRecordingPlace{}, err
	}
	return p, nil
}

// GetPAMRecordingUploadAtOrd returns the staged chunk at one place, with its
// sealed bytes.
func (s *Store) GetPAMRecordingUploadAtOrd(ctx context.Context, tenantID, sessionID string, ord int) (PAMRecordingUpload, error) {
	var u PAMRecordingUpload
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		row := tx.QueryRow(ctx, `SELECT `+pamRecordingUploadMeta+`, sealed FROM pam_recording_uploads
			WHERE tenant_id = $1::uuid AND session_id = $2::uuid AND ord = $3`, tenantID, sessionID, ord)
		return row.Scan(&u.TenantID, &u.SessionID, &u.Attempt, &u.Seq, &u.Ord, &u.GatewayAgentID, &u.SHA256, &u.SealedSHA256, &u.Chain, &u.Size, &u.Final, &u.StagedAt, &u.Sealed)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return PAMRecordingUpload{}, ErrPAMRecordingUploadNotFound
	}
	return u, err
}
