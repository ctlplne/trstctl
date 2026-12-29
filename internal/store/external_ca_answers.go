// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

const (
	// ExternalCARefusedCertificate is an order the CA answered with a
	// certificate that the rule refuses. It waits for a person.
	ExternalCARefusedCertificate = "refused_certificate"
	// ExternalCAAnswer is what the CA said about an order it refused or has not
	// filled yet.
	ExternalCAAnswer = "answer"
	// ExternalCARevocationRefused is a CA's refusal to revoke a certificate,
	// which is therefore still trusted.
	ExternalCARevocationRefused = "revocation_refused"

	ExternalCARevocationRequested = "requested"
	ExternalCARevocationDone      = "revoked"
	ExternalCARevocationByHand    = "by_hand"
	// ExternalCARevocationDeclined is a revocation that trstctl gave up: the
	// certificate is valid until somebody revokes it at the CA.
	ExternalCARevocationDeclined = "declined"
)

// ExternalCAOrderNote is what a CA answered to one order.
type ExternalCAOrderNote struct {
	OperationKey string
	AuthorityID  string
	IdentityID   string
	Kind         string
	Detail       string
	Serial       string
	Revocation   string
	// Generation counts the orders already made for this operation after a
	// refused certificate; RetryAllowed lets one more be made.
	Generation   int
	RetryAllowed bool
	NotedAt      time.Time
}

// Waiting reports whether a refused certificate still waits for a person.
func (n ExternalCAOrderNote) Waiting() bool {
	return n.Kind == ExternalCARefusedCertificate && !n.RetryAllowed
}

// Sentence is the note as a person reads it, with what became of a refused
// certificate.
func (n ExternalCAOrderNote) Sentence() string {
	if n.Kind != ExternalCARefusedCertificate {
		return n.Detail
	}
	switch n.Revocation {
	case ExternalCARevocationDone:
		return n.Detail + " trstctl revoked that certificate (serial " + n.Serial + ") at the CA. Correct the rule or the CA, then try again."
	case ExternalCARevocationRequested:
		return n.Detail + " trstctl is revoking that certificate (serial " + n.Serial + ") at the CA. Correct the rule or the CA, then try again."
	case ExternalCARevocationDeclined:
		return n.Detail + " trstctl gave up revoking that certificate: revoke serial " + n.Serial + " at the CA. Then correct the rule or the CA and try again."
	default:
		return n.Detail + " trstctl cannot revoke at this CA: revoke serial " + n.Serial + " there. Then correct the rule or the CA and try again."
	}
}

// ExternalCARevocationKey is the operation key of the revocation of one
// certificate.
func ExternalCARevocationKey(fingerprint string) string { return "revoke:" + fingerprint }

// RevocationRefusal is what a CA said when it refused to revoke a certificate.
type RevocationRefusal struct {
	AuthorityID string
	Answer      string
	RefusedAt   time.Time
}

// revocationRefusalsRead keeps, by fingerprint, the refusals of the CAs.
func revocationRefusalsRead(tenantID string, fingerprints []string, out map[string]RevocationRefusal) readStep {
	keys := make([]string, len(fingerprints))
	for i, fingerprint := range fingerprints {
		keys[i] = ExternalCARevocationKey(fingerprint)
	}
	return readStep{TenantRead{sql: `SELECT operation_key, authority_id, detail, noted_at FROM external_ca_order_notes
		WHERE tenant_id=$1 AND kind='revocation_refused' AND operation_key=ANY($2::text[])`, args: []any{tenantID, keys}},
		func(rows pgx.Rows) error {
			var key string
			var refusal RevocationRefusal
			_, err := pgx.ForEachRow(rows, []any{&key, &refusal.AuthorityID, &refusal.Answer, &refusal.RefusedAt}, func() error {
				out[strings.TrimPrefix(key, "revoke:")] = refusal
				return nil
			})
			return err
		}}
}

// ExternalCACheck is the last connection check of one CA.
type ExternalCACheck struct {
	AuthorityID string
	OK          bool
	Reason      string
	CheckedAt   time.Time
}

// ApplyExternalCAOrderNotedTx keeps the latest answer to one order.
func (s *Store) ApplyExternalCAOrderNotedTx(ctx context.Context, tx pgx.Tx, tenantID string, n ExternalCAOrderNote, sequence uint64) error {
	seq, err := externalCAHeldSequence(sequence)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `
		INSERT INTO external_ca_order_notes (tenant_id, operation_key, authority_id, identity_id, kind, detail, serial, revocation, generation, noted_at, event_sequence)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
		ON CONFLICT (tenant_id, operation_key) DO UPDATE SET authority_id = EXCLUDED.authority_id, identity_id = EXCLUDED.identity_id,
		    kind = EXCLUDED.kind, detail = EXCLUDED.detail, serial = EXCLUDED.serial, revocation = EXCLUDED.revocation,
		    generation = EXCLUDED.generation, retry_allowed = false, noted_at = EXCLUDED.noted_at, event_sequence = EXCLUDED.event_sequence
		WHERE external_ca_order_notes.event_sequence < EXCLUDED.event_sequence
		  AND (external_ca_order_notes.kind <> 'refused_certificate' OR EXCLUDED.kind = 'refused_certificate')`,
		tenantID, n.OperationKey, n.AuthorityID, n.IdentityID, n.Kind, n.Detail, n.Serial, n.Revocation, n.Generation, n.NotedAt.UTC(), seq)
	return err
}

// ApplyExternalCARefusedRevokedTx records that the CA revoked a refused
// certificate.
func (s *Store) ApplyExternalCARefusedRevokedTx(ctx context.Context, tx pgx.Tx, tenantID, operationKey, serial string) error {
	_, err := tx.Exec(ctx, `UPDATE external_ca_order_notes SET revocation = 'revoked'
		WHERE tenant_id = $1 AND operation_key = $2 AND serial = $3`, tenantID, operationKey, serial)
	return err
}

// ExternalCARetryRow is one failed outbox command and how often it had been
// tried when a retry was granted.
type ExternalCARetryRow struct {
	OutboxID int64
	Attempts int
}

// ExternalCAFailedCommandsTx locks and reads the failed issuance commands of an
// identity, which one retry grant may queue again.
func (s *Store) ExternalCAFailedCommandsTx(ctx context.Context, tx pgx.Tx, tenantID, identityID string) ([]ExternalCARetryRow, error) {
	rows, err := tx.Query(ctx, `SELECT o.id, o.attempts FROM outbox o
		WHERE o.tenant_id = $1 AND o.status = 'failed' AND o.attempts > 0
		  AND (o.destination, o.idempotency_key) IN (
		      SELECT 'ca.issue', 'transition:' || t.idempotency_key FROM identity_transitions t
		       WHERE t.tenant_id = $1 AND t.identity_id = $2::uuid AND t.event_type = 'identity.issued' AND t.idempotency_key <> ''
		      UNION ALL
		      SELECT 'endpoint.renew', 'host-issue:issue:transition:' || t.idempotency_key FROM identity_transitions t
		       WHERE t.tenant_id = $1 AND t.identity_id = $2::uuid AND t.event_type = 'identity.issued' AND t.idempotency_key <> '')
		ORDER BY o.id FOR UPDATE OF o`, tenantID, identityID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[ExternalCARetryRow])
}

// ApplyExternalCARetryAllowedTx lets one more order be made for an identity
// whose certificate was refused, and puts the named failed commands back in the
// queue for one attempt each. A command tried since the grant is left alone.
func (s *Store) ApplyExternalCARetryAllowedTx(ctx context.Context, tx pgx.Tx, tenantID, identityID, operationKey string, commands []ExternalCARetryRow, at time.Time) error {
	if _, err := tx.Exec(ctx, `UPDATE external_ca_order_notes SET retry_allowed = true
		WHERE tenant_id = $1 AND operation_key = $2 AND identity_id = $3`, tenantID, operationKey, identityID); err != nil {
		return err
	}
	for _, command := range commands {
		if _, err := tx.Exec(ctx, `UPDATE outbox SET status = 'pending', next_attempt_at = $4, worker_id = NULL, lease_until = NULL,
			    retry_attempt_limit = $3 + 1
			WHERE tenant_id = $1 AND id = $2 AND attempts = $3 AND status = 'failed'
			  AND destination IN ('ca.issue', 'endpoint.renew')`, tenantID, command.OutboxID, command.Attempts, at.UTC()); err != nil {
			return err
		}
	}
	return nil
}

// ApplyExternalCAOrdersClearedTx forgets the answers about an identity once a
// CA has given it a certificate that keeps the rule. A refused certificate that
// is still valid stays on record: until the CA has revoked it, or a person who
// read that trstctl gave up has tried again.
func (s *Store) ApplyExternalCAOrdersClearedTx(ctx context.Context, tx pgx.Tx, tenantID, identityID string) error {
	_, err := tx.Exec(ctx, `DELETE FROM external_ca_order_notes WHERE tenant_id = $1 AND identity_id = $2 AND identity_id <> ''
		AND NOT (kind = 'refused_certificate' AND (revocation = 'requested' OR revocation = 'declined' AND NOT retry_allowed))`,
		tenantID, identityID)
	return err
}

// ApplyExternalCACheckedTx keeps the last connection check of one CA.
func (s *Store) ApplyExternalCACheckedTx(ctx context.Context, tx pgx.Tx, tenantID string, c ExternalCACheck, sequence uint64) error {
	seq, err := externalCAHeldSequence(sequence)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `
		INSERT INTO external_ca_checks (tenant_id, authority_id, ok, reason, checked_at, event_sequence)
		VALUES ($1, $2, $3, $4, $5, $6)
		ON CONFLICT (tenant_id, authority_id) DO UPDATE SET ok = EXCLUDED.ok, reason = EXCLUDED.reason,
		    checked_at = EXCLUDED.checked_at, event_sequence = EXCLUDED.event_sequence
		WHERE external_ca_checks.event_sequence < EXCLUDED.event_sequence`,
		tenantID, c.AuthorityID, c.OK, c.Reason, c.CheckedAt.UTC(), seq)
	return err
}

const externalCANoteColumns = `operation_key, authority_id, identity_id, kind, detail, serial, revocation, generation, retry_allowed, noted_at`

func (s *Store) externalCAOrderNotes(ctx context.Context, tenantID, where string, args ...any) ([]ExternalCAOrderNote, error) {
	var out []ExternalCAOrderNote
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+externalCANoteColumns+` FROM external_ca_order_notes WHERE tenant_id = $1 AND `+
			where+` ORDER BY noted_at DESC, operation_key LIMIT 200`, append([]any{tenantID}, args...)...)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (ExternalCAOrderNote, error) {
			var n ExternalCAOrderNote
			err := row.Scan(&n.OperationKey, &n.AuthorityID, &n.IdentityID, &n.Kind, &n.Detail, &n.Serial, &n.Revocation,
				&n.Generation, &n.RetryAllowed, &n.NotedAt)
			return n, err
		})
		return err
	})
	return out, err
}

// ExternalCAOrderNote reads the answer to one order.
func (s *Store) ExternalCAOrderNote(ctx context.Context, tenantID, operationKey string) (ExternalCAOrderNote, bool, error) {
	notes, err := s.externalCAOrderNotes(ctx, tenantID, `operation_key = $2`, operationKey)
	if err != nil || len(notes) == 0 {
		return ExternalCAOrderNote{}, false, err
	}
	return notes[0], true, nil
}

// ExternalCAIdentityNote is the newest answer about an identity, a refused
// certificate that waits for a person first.
func (s *Store) ExternalCAIdentityNote(ctx context.Context, tenantID, identityID string) (ExternalCAOrderNote, bool, error) {
	notes, err := s.externalCAOrderNotes(ctx, tenantID, `identity_id = $2 AND identity_id <> ''`, identityID)
	if err != nil || len(notes) == 0 {
		return ExternalCAOrderNote{}, false, err
	}
	for _, note := range notes {
		if note.Waiting() {
			return note, true, nil
		}
	}
	return notes[0], true, nil
}

// ExternalCAWaitingRefusals lists the refused certificates that wait for a
// person, newest first.
func (s *Store) ExternalCAWaitingRefusals(ctx context.Context, tenantID string) ([]ExternalCAOrderNote, error) {
	return s.externalCAOrderNotes(ctx, tenantID, `kind = 'refused_certificate' AND NOT retry_allowed`)
}

// ExternalCALastAnswer is when a CA last answered, and to what: a connection
// check or an order.
type ExternalCALastAnswer struct {
	To     string
	OK     bool
	Reason string
	At     time.Time
}

// ExternalCALastAnswers reads, for each named CA of the tenant, the newest of
// its last check, its last refused or waiting order and its last certificate.
// The certificate is one row of certificates_source_created_idx for each CA.
func (s *Store) ExternalCALastAnswers(ctx context.Context, tenantID string, authorityIDs []string) (map[string]ExternalCALastAnswer, error) {
	out := map[string]ExternalCALastAnswer{}
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT DISTINCT ON (ca.id) ca.id, answer.answered_to, answer.ok, answer.reason, answer.at
			  FROM unnest($2::text[]) AS ca(id)
			  CROSS JOIN LATERAL (
			    (SELECT 'check' AS answered_to, ok, reason, checked_at AS at
			       FROM external_ca_checks WHERE tenant_id = $1 AND authority_id = ca.id)
			    UNION ALL
			    (SELECT 'order', false, detail, noted_at FROM external_ca_order_notes
			      WHERE tenant_id = $1 AND authority_id = ca.id ORDER BY noted_at DESC LIMIT 1)
			    UNION ALL
			    (SELECT 'order', true, '', created_at FROM certificates
			      WHERE tenant_id = $1 AND source = 'external-ca:' || ca.id ORDER BY created_at DESC LIMIT 1)
			  ) answer
			 ORDER BY ca.id, answer.at DESC`, tenantID, authorityIDs)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			var last ExternalCALastAnswer
			if err := rows.Scan(&id, &last.To, &last.OK, &last.Reason, &last.At); err != nil {
				return err
			}
			out[id] = last
		}
		return rows.Err()
	})
	return out, err
}

// OpenExternalCAOrderKey is the key of an order for the same request that the
// CA has not completed yet, or "".
func (s *Store) OpenExternalCAOrderKey(ctx context.Context, tenantID, authorityID, requestBinding string) (string, error) {
	var key string
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT idempotency_key FROM outbox
			WHERE tenant_id = $1 AND destination = 'external-ca.issue' AND status IN ('pending', 'processing')
			  AND convert_from(payload, 'UTF8')::jsonb ->> 'authority_id' = $2
			  AND convert_from(payload, 'UTF8')::jsonb ->> 'request_binding' = $3
			ORDER BY id LIMIT 1`, tenantID, authorityID, requestBinding).Scan(&key)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	return key, err
}

// ends, or the zero time when there is none: how soon an order for them is
// needed.
func (s *Store) CertificateNeededBy(ctx context.Context, tenantID string, dnsNames []string) (time.Time, error) {
	var until *time.Time
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT max(not_after) FROM certificates
			WHERE tenant_id = $1 AND status = 'active' AND sans @> $2::text[]`, tenantID, dnsNames).Scan(&until)
	})
	if err != nil || until == nil || len(dnsNames) == 0 {
		return time.Time{}, err
	}
	return *until, nil
}
