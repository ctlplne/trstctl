// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// Moves of every certificate that one authority issued: the projections of
// issuer.move.started and issuer.move.site_recorded.

// ErrIssuerMoveNotFound is a move this tenant does not have.
var ErrIssuerMoveNotFound = errors.New("store: issuer move not found")

// WithIssuerMoveLock serializes the commands that advance or roll back moves within
// one tenant, so two browsers never run the same site at once. A competing caller gets
// a retryable error.
func (s *Store) WithIssuerMoveLock(ctx context.Context, tenantID string, fn func() error) error {
	return pgx.BeginFunc(ctx, s.lockSessionPool(ctx), func(tx pgx.Tx) error {
		var acquired bool
		if err := tx.QueryRow(ctx, `SELECT pg_try_advisory_xact_lock(hashtextextended($1, 0))`,
			"issuer-move:"+tenantID).Scan(&acquired); err != nil {
			return err
		}
		if !acquired {
			return ErrResourceAdmissionBusy
		}
		return fn()
	})
}

// IssuerMove is one reviewed move. Sites keeps the reviewed requests and their last
// answer; their shape belongs to the API that wrote them.
type IssuerMove struct {
	ID         string
	Authority  string
	IssuerName string
	CreatedBy  string
	CreatedAt  time.Time
	Sites      []IssuerMoveSite
}

// IssuerMoveSite is one site of a move.
type IssuerMoveSite struct {
	Ordinal int    `json:"ordinal"`
	Key     string `json:"key"`
	Name    string `json:"name"`
	Place   string `json:"place"`
	// Request is the endpoint binding request the operator reviewed, with its preview
	// fingerprint. It is empty for a site that cannot be moved.
	Request           json.RawMessage `json:"request,omitempty"`
	CurrentKey        string          `json:"current_key,omitempty"`
	NewKey            string          `json:"new_key,omitempty"`
	IdentityID        string          `json:"identity_id,omitempty"`
	TargetID          string          `json:"target_id,omitempty"`
	Outcome           string          `json:"outcome,omitempty"`
	Detail            string          `json:"detail,omitempty"`
	ApprovalRequestID string          `json:"approval_request_id,omitempty"`
}

// ApplyIssuerMoveStartedTx projects a reviewed move. A replay adds nothing.
func (s *Store) ApplyIssuerMoveStartedTx(ctx context.Context, tx pgx.Tx, tenantID string, move IssuerMove, sequence uint64) error {
	seq, err := switchingSequence(sequence)
	if err != nil {
		return err
	}
	sites, err := json.Marshal(move.Sites)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `
		INSERT INTO issuer_moves (tenant_id, id, authority, issuer_name, created_by, created_at, sites, event_sequence)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		ON CONFLICT (tenant_id, id) DO NOTHING`,
		tenantID, move.ID, move.Authority, move.IssuerName, move.CreatedBy, move.CreatedAt.UTC(), sites, seq)
	return err
}

// ApplyIssuerMoveSiteRecordedTx replaces what one site last answered.
func (s *Store) ApplyIssuerMoveSiteRecordedTx(ctx context.Context, tx pgx.Tx, tenantID, moveID string, ordinal int,
	identityID, targetID, outcome, detail, approvalRequestID string, sequence uint64) error {
	seq, err := switchingSequence(sequence)
	if err != nil {
		return err
	}
	answer, err := json.Marshal(map[string]string{"identity_id": identityID, "target_id": targetID, "outcome": outcome,
		"detail": detail, "approval_request_id": approvalRequestID})
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `UPDATE issuer_moves
		SET sites = jsonb_set(sites, ARRAY[$3::int::text], (sites->$3::int) || $4::jsonb), event_sequence = $5
		WHERE tenant_id = $1 AND id = $2 AND $3::int >= 0 AND $3::int < jsonb_array_length(sites)`,
		tenantID, moveID, ordinal, answer, seq)
	return err
}

const issuerMoveColumns = `id::text, authority, issuer_name, created_by, created_at, sites`

func scanIssuerMove(row pgx.Row) (IssuerMove, error) {
	var move IssuerMove
	var sites []byte
	if err := row.Scan(&move.ID, &move.Authority, &move.IssuerName, &move.CreatedBy, &move.CreatedAt, &sites); err != nil {
		return IssuerMove{}, err
	}
	return move, json.Unmarshal(sites, &move.Sites)
}

// GetIssuerMove reads one move.
func (s *Store) GetIssuerMove(ctx context.Context, tenantID, id string) (IssuerMove, error) {
	var move IssuerMove
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		move, err = scanIssuerMove(tx.QueryRow(ctx, `SELECT `+issuerMoveColumns+
			` FROM issuer_moves WHERE tenant_id = $1 AND id = $2`, tenantID, id))
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return IssuerMove{}, ErrIssuerMoveNotFound
	}
	return move, err
}

// ListIssuerMoves reads the newest moves first.
func (s *Store) ListIssuerMoves(ctx context.Context, tenantID string, limit int) ([]IssuerMove, error) {
	moves := []IssuerMove{}
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+issuerMoveColumns+
			` FROM issuer_moves WHERE tenant_id = $1 ORDER BY created_at DESC, id LIMIT $2`, tenantID, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			move, err := scanIssuerMove(rows)
			if err != nil {
				return err
			}
			moves = append(moves, move)
		}
		return rows.Err()
	})
	return moves, err
}
