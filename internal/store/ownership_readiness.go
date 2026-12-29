// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

const (
	OwnershipReadinessOwner     = "current_owner_attestation"
	OwnershipReadinessException = "active_exception"
	// OwnershipReadinessLapsed is the renewal of a certificate that was in service
	// while nobody had confirmed its owner record in time.
	OwnershipReadinessLapsed = "renewal_without_current_attestation"
)

var ErrOwnershipNotReady = errors.New("store: ownership is not ready")

// OwnershipNotReadyError is intentionally structured: API callers need a safe
// 409 explanation while scheduler and tests need a closed reason code.
type OwnershipNotReadyError struct {
	IdentityID string
	Reason     string
}

func (e *OwnershipNotReadyError) Error() string {
	if e == nil {
		return ErrOwnershipNotReady.Error()
	}
	return fmt.Sprintf("%s: identity %s: %s", ErrOwnershipNotReady, e.IdentityID, e.Reason)
}

func (e *OwnershipNotReadyError) Unwrap() error { return ErrOwnershipNotReady }

// OwnershipException is the tenant projection of one explicit temporary
// decision to let an identity reach steady state without normal owner authority.
type OwnershipException struct {
	ID               string
	TenantID         string
	IdentityID       string
	Reason           string
	GrantedBy        string
	GrantedAt        time.Time
	ExpiresAt        time.Time
	RevokedBy        string
	RevokedAt        *time.Time
	RevocationReason string
	CreatedEventID   string
	LastEventSeq     uint64
}

func (e OwnershipException) Active(at time.Time) bool {
	return e.RevokedAt == nil && at.UTC().Before(e.ExpiresAt.UTC())
}

// OwnershipReadinessEvidence is copied into identity.deployed/identity.renewed.
// It freezes the exact authority used at command time, so cold replay validates
// the same owner decision or exception at that point in history rather than
// evaluating today's mutable clock.
type OwnershipReadinessEvidence struct {
	Mode               string     `json:"mode"`
	IdentityID         string     `json:"identity_id"`
	OwnerID            string     `json:"owner_id,omitempty"`
	OwnerModelDigest   string     `json:"owner_model_digest,omitempty"`
	AttestedBy         string     `json:"attested_by,omitempty"`
	VerifiedAt         *time.Time `json:"verified_at,omitempty"`
	AttestationDueAt   *time.Time `json:"attestation_due_at,omitempty"`
	ExceptionID        string     `json:"exception_id,omitempty"`
	ExceptionReason    string     `json:"exception_reason,omitempty"`
	ExceptionGrantedBy string     `json:"exception_granted_by,omitempty"`
	ExceptionGrantedAt *time.Time `json:"exception_granted_at,omitempty"`
	ExceptionExpiresAt *time.Time `json:"exception_expires_at,omitempty"`
	// LapseReason says why the owner record was no authority, in the lapsed mode.
	LapseReason string    `json:"lapse_reason,omitempty"`
	EvaluatedAt time.Time `json:"evaluated_at"`
}

// attestationCadence is the cadence that applied when the evidence was made. The setting may
// have changed since, and history has to read the same under any later value.
func (e OwnershipReadinessEvidence) attestationCadence() (time.Duration, error) {
	if e.VerifiedAt == nil || e.AttestationDueAt == nil {
		return DefaultOwnershipAttestationCadence, nil // no confirmation, so no date depends on it
	}
	cadence := e.AttestationDueAt.Sub(*e.VerifiedAt)
	if cadence <= 0 || cadence > maxOwnershipAttestationCadence {
		return 0, fmt.Errorf("store: ownership-readiness evidence has an impossible cadence")
	}
	return cadence, nil
}

// maxOwnershipAttestationCadence is the longest cadence that the configuration accepts.
const maxOwnershipAttestationCadence = 365 * 24 * time.Hour

// ResolveOwnershipReadinessTx locks the identity, its owner, and the chosen
// exception under one tenant transaction. A concurrent edit therefore wins
// either before this proof (and is observed) or after the deployment commit.
func (s *Store) ResolveOwnershipReadinessTx(
	ctx context.Context,
	tx pgx.Tx,
	tenantID, identityID string,
	at time.Time,
	cadence time.Duration,
) (OwnershipReadinessEvidence, error) {
	if tenantID == "" || identityID == "" || cadence <= 0 {
		return OwnershipReadinessEvidence{}, fmt.Errorf("store: ownership readiness requires tenant, identity, and positive cadence")
	}
	at = at.UTC()
	record, err := ownershipRecordOf(ctx, tx, tenantID, identityID, cadence)
	if err != nil {
		return OwnershipReadinessEvidence{}, err
	}
	if evidence, ok := record.current(at); ok {
		return evidence, nil
	}
	if evidence, ok, err := record.exception(ctx, tx, at); err != nil || ok {
		return evidence, err
	}
	return OwnershipReadinessEvidence{}, &OwnershipNotReadyError{IdentityID: identityID, Reason: record.lapseReason()}
}

// ResolveRenewalOwnershipTx is ResolveOwnershipReadinessTx for the end of a renewal. The
// certificate is in service already, so an owner record that nobody confirmed in time does not
// end that service: the evidence records the lapse with what is known about it.
func (s *Store) ResolveRenewalOwnershipTx(
	ctx context.Context,
	tx pgx.Tx,
	tenantID, identityID string,
	at time.Time,
	cadence time.Duration,
) (OwnershipReadinessEvidence, error) {
	evidence, err := s.ResolveOwnershipReadinessTx(ctx, tx, tenantID, identityID, at, cadence)
	var lapsed *OwnershipNotReadyError
	if !errors.As(err, &lapsed) {
		return evidence, err
	}
	record, err := ownershipRecordOf(ctx, tx, tenantID, identityID, cadence)
	if err != nil {
		return OwnershipReadinessEvidence{}, err
	}
	return record.lapsed(at.UTC()), nil
}

// ownershipRecord is the locked owner record of one identity, as the readiness rules read it.
type ownershipRecord struct {
	tenantID, identityID string
	owner                Owner
	digest               string
	due                  *time.Time
}

func ownershipRecordOf(ctx context.Context, tx pgx.Tx, tenantID, identityID string, cadence time.Duration) (ownershipRecord, error) {
	var owner Owner
	var kind string
	err := tx.QueryRow(ctx, `
		SELECT o.id::text, o.tenant_id::text, o.kind, o.name, o.email, o.created_at,
		       coalesce(o.application_id, ''), coalesce(o.service, ''),
		       coalesce(o.business_unit, ''), coalesce(o.environment, ''),
		       o.escalation_chain, o.ownership_verified_at,
		       coalesce(o.ownership_verified_by, ''), coalesce(o.ownership_model_digest, '')
		  FROM identities AS i
		  JOIN owners AS o ON o.tenant_id = i.tenant_id AND o.id = i.owner_id
		 WHERE i.tenant_id = $1 AND i.id = $2
		 FOR UPDATE OF i, o`, tenantID, identityID).Scan(
		&owner.ID, &owner.TenantID, &kind, &owner.Name, &owner.Email, &owner.CreatedAt,
		&owner.ApplicationID, &owner.Service, &owner.BusinessUnit, &owner.Environment,
		&owner.EscalationChain, &owner.OwnershipVerifiedAt,
		&owner.OwnershipVerifiedBy, &owner.OwnershipModelDigest,
	)
	if err != nil {
		return ownershipRecord{}, err
	}
	owner.Kind = OwnerKind(kind)
	digest, err := OwnerModelDigest(owner)
	if err != nil {
		return ownershipRecord{}, err
	}
	return ownershipRecord{tenantID: tenantID, identityID: identityID, owner: owner, digest: digest,
		due: owner.OwnershipAttestationDueAt(cadence)}, nil
}

// current is the evidence of a confirmation that covers the record as it is now.
func (r ownershipRecord) current(at time.Time) (OwnershipReadinessEvidence, bool) {
	if !r.owner.OwnershipComplete() || r.owner.OwnershipVerifiedAt == nil ||
		strings.TrimSpace(r.owner.OwnershipVerifiedBy) == "" ||
		r.owner.OwnershipModelDigest != r.digest || r.due == nil || !at.Before(*r.due) {
		return OwnershipReadinessEvidence{}, false
	}
	return r.evidence(OwnershipReadinessOwner, at), true
}

// lapsed is the evidence of a renewal without a confirmation.
func (r ownershipRecord) lapsed(at time.Time) OwnershipReadinessEvidence {
	evidence := r.evidence(OwnershipReadinessLapsed, at)
	evidence.LapseReason = r.lapseReason()
	return evidence
}

func (r ownershipRecord) evidence(mode string, at time.Time) OwnershipReadinessEvidence {
	evidence := OwnershipReadinessEvidence{Mode: mode, IdentityID: r.identityID, OwnerID: r.owner.ID,
		OwnerModelDigest: r.digest, AttestedBy: r.owner.OwnershipVerifiedBy, EvaluatedAt: at}
	if r.owner.OwnershipVerifiedAt != nil {
		verified := r.owner.OwnershipVerifiedAt.UTC()
		evidence.VerifiedAt = &verified
	}
	if r.due != nil {
		due := r.due.UTC()
		evidence.AttestationDueAt = &due
	}
	return evidence
}

func (r ownershipRecord) lapseReason() string {
	switch {
	case !r.owner.OwnershipComplete():
		return "owner_application_model_is_incomplete"
	case r.owner.OwnershipVerifiedAt != nil && r.owner.OwnershipModelDigest != r.digest:
		return "owner_application_model_changed_after_attestation"
	default:
		return "ownership_attestation_is_missing_or_stale"
	}
}

// exception locks and returns the active exception of the identity, if there is one.
func (r ownershipRecord) exception(ctx context.Context, tx pgx.Tx, at time.Time) (OwnershipReadinessEvidence, bool, error) {
	var exception OwnershipException
	err := scanOwnershipException(tx.QueryRow(ctx, `
		SELECT id::text, tenant_id::text, identity_id::text, reason, granted_by,
		       granted_at, expires_at, coalesce(revoked_by, ''), revoked_at,
		       coalesce(revocation_reason, ''), created_event_id::text, last_event_seq
		  FROM ownership_readiness_exceptions
		 WHERE tenant_id = $1 AND identity_id = $2
		   AND revoked_at IS NULL AND expires_at > $3
		 ORDER BY expires_at DESC, id
		 LIMIT 1
		 FOR UPDATE`, r.tenantID, r.identityID, at), &exception)
	if errors.Is(err, pgx.ErrNoRows) {
		return OwnershipReadinessEvidence{}, false, nil
	}
	if err != nil {
		return OwnershipReadinessEvidence{}, false, err
	}
	grantedAt, expiresAt := exception.GrantedAt.UTC(), exception.ExpiresAt.UTC()
	return OwnershipReadinessEvidence{
		Mode: OwnershipReadinessException, IdentityID: r.identityID, OwnerID: r.owner.ID,
		ExceptionID: exception.ID, ExceptionReason: exception.Reason,
		ExceptionGrantedBy: exception.GrantedBy, ExceptionGrantedAt: &grantedAt,
		ExceptionExpiresAt: &expiresAt, EvaluatedAt: at,
	}, true, nil
}

// ValidateOwnershipReadinessEvidenceTx reads the authority that the evidence names again, at the
// immutable event time and with the cadence of that time, and compares every field. It is called
// before the event is written and by the projector, including during a zero-state replay.
func (s *Store) ValidateOwnershipReadinessEvidenceTx(ctx context.Context, tx pgx.Tx, tenantID string, evidence OwnershipReadinessEvidence) error {
	cadence, err := evidence.attestationCadence()
	if err != nil {
		return err
	}
	at := evidence.EvaluatedAt.UTC()
	record, err := ownershipRecordOf(ctx, tx, tenantID, evidence.IdentityID, cadence)
	if err != nil {
		return err
	}
	var current OwnershipReadinessEvidence
	found := false
	switch evidence.Mode {
	case OwnershipReadinessOwner:
		current, found = record.current(at)
	case OwnershipReadinessException:
		current, found, err = record.exception(ctx, tx, at)
	case OwnershipReadinessLapsed:
		if _, confirmed := record.current(at); !confirmed {
			current, found = record.lapsed(at), true
		}
	}
	if err != nil {
		return err
	}
	if !found {
		return &OwnershipNotReadyError{IdentityID: evidence.IdentityID, Reason: record.lapseReason()}
	}
	if !reflect.DeepEqual(current, evidence) {
		return fmt.Errorf("store: immutable ownership-readiness evidence drifted")
	}
	return nil
}

func (s *Store) ApplyOwnershipExceptionGrantedTx(ctx context.Context, tx pgx.Tx, exception OwnershipException) error {
	tag, err := tx.Exec(ctx, `
		INSERT INTO ownership_readiness_exceptions
		       (tenant_id, id, identity_id, reason, granted_by, granted_at, expires_at,
		        created_event_id, last_event_seq)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
		ON CONFLICT (tenant_id, id) DO UPDATE
		   SET last_event_seq = greatest(ownership_readiness_exceptions.last_event_seq, EXCLUDED.last_event_seq)
		 WHERE ownership_readiness_exceptions.identity_id = EXCLUDED.identity_id
		   AND ownership_readiness_exceptions.reason = EXCLUDED.reason
		   AND ownership_readiness_exceptions.granted_by = EXCLUDED.granted_by
		   AND ownership_readiness_exceptions.granted_at = EXCLUDED.granted_at
		   AND ownership_readiness_exceptions.expires_at = EXCLUDED.expires_at
		   AND ownership_readiness_exceptions.created_event_id = EXCLUDED.created_event_id`,
		exception.TenantID, exception.ID, exception.IdentityID, exception.Reason,
		exception.GrantedBy, exception.GrantedAt, exception.ExpiresAt,
		exception.CreatedEventID, int64(exception.LastEventSeq)) // #nosec G115 -- event sequences fit PostgreSQL bigint
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return fmt.Errorf("store: ownership exception %s collides with different immutable grant evidence", exception.ID)
	}
	return nil
}

func (s *Store) ApplyOwnershipExceptionRevokedTx(
	ctx context.Context,
	tx pgx.Tx,
	tenantID, id, revokedBy, reason string,
	at time.Time,
	sequence uint64,
) error {
	tag, err := tx.Exec(ctx, `
		UPDATE ownership_readiness_exceptions
		   SET revoked_by = $3, revoked_at = $4, revocation_reason = $5, last_event_seq = $6
		 WHERE tenant_id = $1 AND id = $2 AND revoked_at IS NULL AND last_event_seq < $6`,
		tenantID, id, revokedBy, at, reason, int64(sequence)) // #nosec G115 -- event sequences fit PostgreSQL bigint
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 1 {
		return nil
	}
	// The persisted projection checkpoint can lag an already committed row.
	// A warm catch-up then replays the same revoke. Accept only its exact
	// sequence and event time, and never rewrite an already revoked row: a
	// privacy operation may have erased its free-text actor and reason.
	var priorBy, priorReason string
	var priorAt *time.Time
	var priorSeq int64
	err = tx.QueryRow(ctx, `
		SELECT coalesce(revoked_by, ''), revoked_at, coalesce(revocation_reason, ''), last_event_seq
		  FROM ownership_readiness_exceptions
		 WHERE tenant_id = $1 AND id = $2 FOR UPDATE`, tenantID, id).Scan(
		&priorBy, &priorAt, &priorReason, &priorSeq)
	if errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("store: ownership exception %s cannot be revoked before its grant projection", id)
	}
	if err != nil {
		return err
	}
	// PostgreSQL timestamptz and pgx's binary encoder preserve microseconds;
	// the retained event keeps Go's nanoseconds. Normalize only for this
	// comparison, without changing the immutable event or stored timestamp.
	if priorAt != nil && priorAt.Equal(at.Truncate(time.Microsecond)) && priorSeq == int64(sequence) && // #nosec G115 -- persisted event sequences fit PostgreSQL bigint
		((priorBy == revokedBy && priorReason == reason) ||
			(priorReason == "" && (priorBy == revokedBy || strings.HasPrefix(priorBy, "retained:") || strings.HasPrefix(priorBy, "erased:")))) {
		return nil
	}
	return fmt.Errorf("store: ownership exception %s has conflicting immutable revocation evidence", id)
}

func (s *Store) GetOwnershipException(ctx context.Context, tenantID, id string) (OwnershipException, error) {
	var out OwnershipException
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return scanOwnershipException(tx.QueryRow(ctx, `
			SELECT id::text, tenant_id::text, identity_id::text, reason, granted_by,
			       granted_at, expires_at, coalesce(revoked_by, ''), revoked_at,
			       coalesce(revocation_reason, ''), created_event_id::text, last_event_seq
			  FROM ownership_readiness_exceptions
			 WHERE tenant_id = $1 AND id = $2`, tenantID, id), &out)
	})
	return out, err
}

func (s *Store) ListOwnershipExceptions(ctx context.Context, tenantID, identityID string) ([]OwnershipException, error) {
	return s.listOwnershipExceptions(ctx, tenantID, identityID, OwnershipPage{})
}

func (s *Store) ListOwnershipExceptionsPage(ctx context.Context, tenantID, identityID string, p OwnershipPage) ([]OwnershipException, error) {
	if p.Limit < 1 || p.Limit > 501 {
		return nil, errors.New("invalid ownership exception page size")
	}
	return s.listOwnershipExceptions(ctx, tenantID, identityID, p)
}

// The original history endpoint returns the full history when no paging was requested.
func (s *Store) listOwnershipExceptions(ctx context.Context, tenantID, identityID string, p OwnershipPage) ([]OwnershipException, error) {
	var out []OwnershipException
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT id::text, tenant_id::text, identity_id::text, reason, granted_by,
			       granted_at, expires_at, coalesce(revoked_by, ''), revoked_at,
			       coalesce(revocation_reason, ''), created_event_id::text, last_event_seq
			  FROM ownership_readiness_exceptions
			 WHERE tenant_id = $1 AND identity_id = $2
			   AND ($4::timestamptz IS NULL OR granted_at < $4 OR (granted_at = $4 AND id > NULLIF($5::text,'')::uuid))
			 ORDER BY granted_at DESC, id LIMIT NULLIF($3::int,0)`, tenantID, identityID, p.Limit, p.AfterAt, p.AfterID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var exception OwnershipException
			if err := scanOwnershipException(rows, &exception); err != nil {
				return err
			}
			out = append(out, exception)
		}
		return rows.Err()
	})
	return out, err
}

type ownershipExceptionScanner interface {
	Scan(...any) error
}

func scanOwnershipException(row ownershipExceptionScanner, out *OwnershipException) error {
	var seq int64
	if err := row.Scan(&out.ID, &out.TenantID, &out.IdentityID, &out.Reason, &out.GrantedBy,
		&out.GrantedAt, &out.ExpiresAt, &out.RevokedBy, &out.RevokedAt,
		&out.RevocationReason, &out.CreatedEventID, &seq); err != nil {
		return err
	}
	out.LastEventSeq = uint64(seq) // #nosec G115 -- database constraint/event writer keeps sequence non-negative
	return nil
}

// OwnershipReminderRepeat is how often a confirmation is asked for again while it is missing and
// certificates of the owner are in service.
const OwnershipReminderRepeat = 7 * 24 * time.Hour

// ownershipReminderLead is how long before its end a confirmation is asked for: two weeks, and
// less where confirmations hold for less than three months.
func ownershipReminderLead(cadence time.Duration) time.Duration {
	return min(14*24*time.Hour, cadence/6)
}

func seconds(d time.Duration) float64 { return d.Seconds() }

// ownershipReminderDueSQL holds for the owner record o when somebody has to be asked now. The
// parameters are the time, the cadence, the lead and the repeat, the last three in seconds.
//   - nobody ever confirmed the record: once, and again while certificates are in service;
//   - its confirmation ends soon: once before the end, once at the end, and again after it.
func ownershipReminderDueSQL(now, cadence, lead, repeat string) string {
	ends := "o.ownership_verified_at + make_interval(secs => " + cadence + ")"
	asked := "o.ownership_reattestation_requested_at"
	again := asked + " <= " + now + "::timestamptz - make_interval(secs => " + repeat + ")"
	return `(CASE
		WHEN o.ownership_verified_at IS NULL THEN ` + asked + ` IS NULL
		     OR ` + again + ` AND EXISTS (SELECT 1 FROM identities AS served
		            WHERE served.tenant_id = o.tenant_id AND served.owner_id = o.id
		              AND served.status IN ('deployed', 'renewing', 'renewal_failed'))
		WHEN coalesce(o.ownership_verified_by, '') = '' OR coalesce(o.ownership_model_digest, '') = ''
		     THEN o.ownership_reattestation_requested_for IS DISTINCT FROM o.ownership_verified_at OR ` + again + `
		WHEN o.ownership_reattestation_requested_for IS DISTINCT FROM o.ownership_verified_at
		     THEN ` + ends + ` - make_interval(secs => ` + lead + `) <= ` + now + `
		ELSE ` + ends + ` <= ` + now + ` AND (` + asked + ` < ` + ends + ` OR ` + again + `)
	END)`
}

// ListOwnershipReattestationCandidates returns bounded owner work for one tenant: the records
// for which ownershipReminderDueSQL holds.
func (s *Store) ListOwnershipReattestationCandidates(
	ctx context.Context,
	tenantID string,
	now time.Time,
	cadence time.Duration,
	limit int,
) ([]Owner, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	var out []Owner
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT o.id::text, o.tenant_id::text, o.kind, o.name, o.email, o.created_at,
			       coalesce(o.application_id, ''), coalesce(o.service, ''),
			       coalesce(o.business_unit, ''), coalesce(o.environment, ''),
			       o.escalation_chain, o.ownership_verified_at,
			       coalesce(o.ownership_verified_by, ''), coalesce(o.ownership_model_digest, ''),
			       o.ownership_reattestation_requested_at, o.ownership_reattestation_requested_for
			  FROM owners AS o
			 WHERE o.tenant_id = $1
			   AND coalesce(o.application_id, '') <> '' AND coalesce(o.environment, '') <> ''
			   AND EXISTS (
			       SELECT 1 FROM identities AS i
			        WHERE i.tenant_id = o.tenant_id AND i.owner_id = o.id AND i.status NOT IN ('retired','handed_over'))
			   AND `+ownershipReminderDueSQL("$2", "$3", "$4", "$5")+`
			 ORDER BY o.ownership_verified_at NULLS FIRST, o.id
			 LIMIT $6`, tenantID, now.UTC(), seconds(cadence), seconds(ownershipReminderLead(cadence)), seconds(OwnershipReminderRepeat), limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var owner Owner
			var kind string
			if err := rows.Scan(&owner.ID, &owner.TenantID, &kind, &owner.Name, &owner.Email, &owner.CreatedAt,
				&owner.ApplicationID, &owner.Service, &owner.BusinessUnit, &owner.Environment,
				&owner.EscalationChain, &owner.OwnershipVerifiedAt,
				&owner.OwnershipVerifiedBy, &owner.OwnershipModelDigest,
				&owner.OwnershipReattestationRequestedAt, &owner.OwnershipReattestationRequestedFor); err != nil {
				return err
			}
			owner.Kind = OwnerKind(kind)
			out = append(out, owner)
		}
		return rows.Err()
	})
	return out, err
}

// ClaimOwnershipReattestationCandidateTx repeats the due predicate while holding
// the owner row lock. Two leaders may list the same owner, but only one can turn
// that verification edge into an event/outbox pair.
func (s *Store) ClaimOwnershipReattestationCandidateTx(
	ctx context.Context,
	tx pgx.Tx,
	tenantID, ownerID string,
	now time.Time,
	cadence time.Duration,
) (Owner, bool, error) {
	var owner Owner
	var kind string
	err := tx.QueryRow(ctx, `
		SELECT o.id::text, o.tenant_id::text, o.kind, o.name, o.email, o.created_at,
		       coalesce(o.application_id, ''), coalesce(o.service, ''),
		       coalesce(o.business_unit, ''), coalesce(o.environment, ''),
		       o.escalation_chain, o.ownership_verified_at,
		       coalesce(o.ownership_verified_by, ''), coalesce(o.ownership_model_digest, ''),
		       o.ownership_reattestation_requested_at, o.ownership_reattestation_requested_for
		  FROM owners AS o
		 WHERE o.tenant_id = $1 AND o.id = $2
		   AND coalesce(o.application_id, '') <> '' AND coalesce(o.environment, '') <> ''
		   AND EXISTS (SELECT 1 FROM identities AS i WHERE i.tenant_id = o.tenant_id AND i.owner_id = o.id AND i.status NOT IN ('retired','handed_over'))
		   AND `+ownershipReminderDueSQL("$3", "$4", "$5", "$6")+`
		 FOR UPDATE`, tenantID, ownerID, now.UTC(), seconds(cadence), seconds(ownershipReminderLead(cadence)), seconds(OwnershipReminderRepeat)).Scan(
		&owner.ID, &owner.TenantID, &kind, &owner.Name, &owner.Email, &owner.CreatedAt,
		&owner.ApplicationID, &owner.Service, &owner.BusinessUnit, &owner.Environment,
		&owner.EscalationChain, &owner.OwnershipVerifiedAt,
		&owner.OwnershipVerifiedBy, &owner.OwnershipModelDigest,
		&owner.OwnershipReattestationRequestedAt, &owner.OwnershipReattestationRequestedFor,
	)
	if err == pgx.ErrNoRows {
		return Owner{}, false, nil
	}
	if err != nil {
		return Owner{}, false, err
	}
	owner.Kind = OwnerKind(kind)
	return owner, true, nil
}

func (s *Store) TenantsWithOwnershipReattestationCandidates(
	ctx context.Context,
	now time.Time,
	cadence time.Duration,
) ([]string, error) {
	//trstctl:system-query — scheduler tenant enumeration is intentionally cross-tenant; each returned tenant is processed through WithTenant and FORCE RLS.
	rows, err := s.pool.Query(ctx, `
		SELECT DISTINCT o.tenant_id::text
		  FROM owners AS o
		 WHERE coalesce(o.application_id, '') <> '' AND coalesce(o.environment, '') <> ''
		   AND EXISTS (SELECT 1 FROM identities AS i WHERE i.tenant_id = o.tenant_id AND i.owner_id = o.id AND i.status NOT IN ('retired','handed_over'))
		   AND `+ownershipReminderDueSQL("$1", "$2", "$3", "$4")+`
		 ORDER BY 1`, now.UTC(), seconds(cadence), seconds(ownershipReminderLead(cadence)), seconds(OwnershipReminderRepeat))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var tenants []string
	for rows.Next() {
		var tenant string
		if err := rows.Scan(&tenant); err != nil {
			return nil, err
		}
		tenants = append(tenants, tenant)
	}
	return tenants, rows.Err()
}
