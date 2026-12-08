// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/crypto"
)

// Uncertain deliveries. A tenant lifecycle change (suspend, erase, in-place
// restore) refuses while an outbox row keeps a marker in receiver_pending_ids
// or an agent-claimed job has an attempt with no verified signed receipt. This
// file lists those rows, decides whether each may be released, and applies an
// approved operator release. Nothing here releases by time: a later success or
// an expired lease proves nothing about an earlier stalled worker.

// AgentAttemptsResolvedSQL is the SQL predicate that says every agent attempt of
// the outbox row aliased as alias is resolved: it has a verified signed receipt,
// or an operator recorded that it was abandoned. It is the one definition the
// tenant quiescence check, the retention sweep and the listing share, so an
// operator abandon cannot be counted by one and ignored by another. An
// operator record is a separate fact and never counts as an agent's receipt.
func AgentAttemptsResolvedSQL(alias string) string {
	return fmt.Sprintf(`(%[1]s.claim_attempts >= 0
		AND (%[1]s.claim_attempts <> 0 OR %[1]s.claimed_by_agent_id IS NULL)
		AND %[1]s.claim_attempts = (
			SELECT count(*) FROM generate_series(1, %[1]s.claim_attempts) AS att(n)
			WHERE %[2]s))`, alias, agentAttemptResolvedSQL(alias, "att.n"))
}

// agentAttemptResolvedSQL is the per-attempt half of AgentAttemptsResolvedSQL.
func agentAttemptResolvedSQL(alias, attempt string) string {
	return fmt.Sprintf(`(EXISTS (
				SELECT 1 FROM agent_job_receipts AS receipt
				WHERE receipt.tenant_id=%[1]s.tenant_id AND receipt.job_id=%[1]s.id
				 AND receipt.attempt=%[2]s
				 AND receipt.state='verified'
				 AND receipt.outcome IN ('executed','verified','verify_failed','failed')
				 AND receipt.statement<>'' AND receipt.signature<>''
				 AND receipt.signer_fingerprint<>'')
			OR EXISTS (
				SELECT 1 FROM agent_job_operator_releases AS operator_release
				WHERE operator_release.tenant_id=%[1]s.tenant_id AND operator_release.job_id=%[1]s.id
				 AND operator_release.attempt=%[2]s))`, alias, attempt)
}

// UncertainDelivery is one outbox row that still blocks tenant lifecycle
// changes, with what the release guards need. RowID is the deployment-wide row
// ID: it never leaves the server; the API shows the tenant's masked reference.
type UncertainDelivery struct {
	RowID          int64
	Destination    string
	Status         string
	Attempts       int
	IdempotencyKey string
	CreatedAt      time.Time
	// Payload is the queued command, used only to say in plain words what the
	// delivery concerned. It is not returned as it is.
	Payload []byte
	// Markers are the outcome-uncertain tokens (receiver_pending_ids), sorted.
	Markers []string
	// MarkerAt is when the newest marker was added; nil for a marker that
	// predates the column.
	MarkerAt *time.Time
	// InFlight is true while a worker holds an unexpired lease on the row.
	InFlight bool
	// ClaimAttempts is how many times an agent claimed the job.
	ClaimAttempts int
	// UnresolvedAttempts are the agent attempts with neither a verified signed
	// receipt nor an operator abandon record.
	UnresolvedAttempts []int
	// AgentLeaseLive is true while the current agent claim has an unexpired
	// lease and the claiming agent is still enrolled.
	AgentLeaseLive bool
	// AnomalousClaim is a claim counter the ledger cannot explain (negative, or
	// a claimed job with no attempt). It blocks the tenant and cannot be released.
	AnomalousClaim bool
	// RecentMarker is true while the newest marker is younger than the delivery
	// timeout plus one lease: a worker that started its call may still be running.
	RecentMarker bool
	// Now is the database clock when the row was read.
	Now time.Time
}

// OldestAt is the age anchor shown to operators: the row's creation time.
func (u UncertainDelivery) OldestAt() time.Time { return u.CreatedAt }

// PendingMarkers is how many unresolved delivery markers the row holds.
func (u UncertainDelivery) PendingMarkers() int { return len(u.Markers) }

// Unresolved is the total of uncertain items the row holds.
func (u UncertainDelivery) Unresolved() int { return len(u.Markers) + len(u.UnresolvedAttempts) }

// Blocks reports whether the row currently blocks suspend, erase and restore.
func (u UncertainDelivery) Blocks() bool { return u.Unresolved() > 0 || u.AnomalousClaim }

// ReleaseRefusal says why the row may not be released now, or "" when it may.
// It is a guard against releasing live work, never an automatic release.
func (u UncertainDelivery) ReleaseRefusal() string {
	switch {
	case u.AnomalousClaim:
		return "the job's claim counter is inconsistent, which an operator release cannot explain away; it needs a support investigation"
	case u.Unresolved() == 0:
		return "nothing on this row is unresolved"
	case u.InFlight:
		return "a worker still holds a lease on this delivery, so it may still be running; try again after the lease and the delivery timeout have passed"
	case len(u.Markers) > 0 && u.RecentMarker:
		return "the newest unresolved marker is younger than the delivery timeout plus one lease, so the worker may still be running; try again later"
	case len(u.UnresolvedAttempts) > 0 && u.AgentLeaseLive:
		return "the agent that claimed this job is still enrolled and within its lease, so it may still report; remove the agent or wait for its lease to end"
	}
	return ""
}

// SetDigest binds the exact set an operator reviews: the tenant, the row, its
// destination, the marker tokens and the unresolved attempt numbers. A marker
// added or resolved afterwards changes it, so an approval cannot slide onto a
// different set.
func (u UncertainDelivery) SetDigest(tenantID string) string {
	markers := append([]string(nil), u.Markers...)
	sort.Strings(markers)
	attempts := append([]int(nil), u.UnresolvedAttempts...)
	sort.Ints(attempts)
	raw, _ := json.Marshal(struct {
		Version     int      `json:"v"`
		Tenant      string   `json:"tenant"`
		Row         int64    `json:"row"`
		Destination string   `json:"destination"`
		Markers     []string `json:"markers"`
		Attempts    []int    `json:"attempts"`
	}{1, tenantID, u.RowID, u.Destination, markers, attempts})
	return "sha256:" + crypto.SHA256Hex(raw)
}

const uncertainDeliveryColumns = `q.id, q.destination, q.status, q.attempts, q.idempotency_key, q.created_at, q.payload,
	q.receiver_pending_ids, q.receiver_marker_at,
	(q.status='processing' AND q.lease_until IS NOT NULL AND q.lease_until > now()),
	q.claim_attempts,
	COALESCE((SELECT array_agg(att.n ORDER BY att.n) FROM generate_series(1, q.claim_attempts) AS att(n)
		WHERE NOT %s), '{}'::int[]),
	(q.claimed_by_agent_id IS NOT NULL AND q.claim_expires_at IS NOT NULL AND q.claim_expires_at > now()
	 AND EXISTS (SELECT 1 FROM agents AS ag WHERE ag.tenant_id=q.tenant_id AND ag.id=q.claimed_by_agent_id AND ag.status <> 'offboarded')),
	(q.claim_attempts < 0 OR (q.claim_attempts = 0 AND q.claimed_by_agent_id IS NOT NULL)),
	(q.receiver_marker_at IS NOT NULL AND q.receiver_marker_at + $%d * interval '1 microsecond' > now()),
	now()`

func scanUncertainDelivery(row pgx.Row) (UncertainDelivery, error) {
	var u UncertainDelivery
	var markers []uuid.UUID
	var attempts []int32
	if err := row.Scan(&u.RowID, &u.Destination, &u.Status, &u.Attempts, &u.IdempotencyKey, &u.CreatedAt, &u.Payload,
		&markers, &u.MarkerAt, &u.InFlight, &u.ClaimAttempts, &attempts, &u.AgentLeaseLive, &u.AnomalousClaim,
		&u.RecentMarker, &u.Now); err != nil {
		return UncertainDelivery{}, err
	}
	for _, m := range markers {
		u.Markers = append(u.Markers, m.String())
	}
	sort.Strings(u.Markers)
	for _, n := range attempts {
		u.UnresolvedAttempts = append(u.UnresolvedAttempts, int(n))
	}
	return u, nil
}

// uncertainDeliveryBlocking is the WHERE fragment for a row that blocks: a marker
// or an agent claim the ledger cannot account for.
func uncertainDeliveryBlocking() string {
	return fmt.Sprintf(`(cardinality(q.receiver_pending_ids) > 0 OR NOT %s)`, AgentAttemptsResolvedSQL("q"))
}

func uncertainDeliveryColumnsSQL(minAgeArg int) string {
	return fmt.Sprintf(uncertainDeliveryColumns, agentAttemptResolvedSQL("q", "att.n"), minAgeArg)
}

// ListUncertainDeliveriesTx returns the tenant's blocking rows with id greater
// than after, oldest first. minAge is the delivery timeout plus one lease.
func (s *Store) ListUncertainDeliveriesTx(ctx context.Context, tx pgx.Tx, tenantID string, after int64, limit int, minAge time.Duration) ([]UncertainDelivery, error) {
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	rows, err := tx.Query(ctx, `SELECT `+uncertainDeliveryColumnsSQL(4)+` FROM outbox AS q
		WHERE q.tenant_id=$1 AND q.id > $2 AND `+uncertainDeliveryBlocking()+`
		ORDER BY q.id LIMIT $3`, tenantID, after, limit, minAge.Microseconds())
	if err != nil {
		return nil, fmt.Errorf("store: list uncertain deliveries: %w", err)
	}
	defer rows.Close()
	var out []UncertainDelivery
	for rows.Next() {
		u, err := scanUncertainDelivery(rows)
		if err != nil {
			return nil, fmt.Errorf("store: read uncertain delivery: %w", err)
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// ErrUncertainDeliveryNotFound means the tenant has no blocking row with that ID.
var ErrUncertainDeliveryNotFound = errors.New("store: no uncertain delivery with that reference")

// GetUncertainDeliveryTx reads one blocking row. lock takes the row lock, so a
// release decides on the state it then changes.
func (s *Store) GetUncertainDeliveryTx(ctx context.Context, tx pgx.Tx, tenantID string, rowID int64, minAge time.Duration, lock bool) (UncertainDelivery, error) {
	query := `SELECT ` + uncertainDeliveryColumnsSQL(3) + ` FROM outbox AS q
		WHERE q.tenant_id=$1 AND q.id=$2 AND ` + uncertainDeliveryBlocking()
	if lock {
		query += ` FOR UPDATE OF q`
	}
	u, err := scanUncertainDelivery(tx.QueryRow(ctx, query, tenantID, rowID, minAge.Microseconds()))
	if errors.Is(err, pgx.ErrNoRows) {
		return UncertainDelivery{}, ErrUncertainDeliveryNotFound
	}
	return u, err
}

// UncertainDeliveryRelease is the fact an outbox.uncertain_delivery.released
// event records: which markers were cleared and which agent attempts were
// abandoned on one row.
type UncertainDeliveryRelease struct {
	TenantID    string
	ReleaseID   string
	OutboxID    int64
	Destination string
	Markers     []string
	Attempts    []int
	At          time.Time
}

// ApplyUncertainDeliveryReleasedTx projects a release: it removes exactly the
// named markers (no other marker, and never a marker added since) and records
// each abandoned agent attempt in its own table, apart from any agent receipt.
// Replaying it is harmless. A missing row (retention, erasure) is not an error.
func (s *Store) ApplyUncertainDeliveryReleasedTx(ctx context.Context, tx pgx.Tx, r UncertainDeliveryRelease) error {
	if r.TenantID == "" || r.OutboxID <= 0 || r.ReleaseID == "" || (len(r.Markers) == 0 && len(r.Attempts) == 0) {
		return errors.New("store: an uncertain-delivery release needs a tenant, a row, an ID and something released")
	}
	tokens := make([]uuid.UUID, 0, len(r.Markers))
	for _, m := range r.Markers {
		id, err := uuid.Parse(m)
		if err != nil {
			return errors.New("store: an uncertain-delivery release names a marker that is not a token")
		}
		tokens = append(tokens, id)
	}
	if len(tokens) > 0 {
		if _, err := tx.Exec(ctx, `UPDATE outbox
			SET receiver_pending_ids = ARRAY(SELECT t FROM unnest(receiver_pending_ids) AS t WHERE t <> ALL($3::uuid[]))
			WHERE tenant_id=$1 AND id=$2 AND destination=$4`, r.TenantID, r.OutboxID, tokens, r.Destination); err != nil {
			return fmt.Errorf("store: project uncertain-delivery release: %w", err)
		}
	}
	for _, attempt := range r.Attempts {
		if attempt <= 0 {
			return errors.New("store: an uncertain-delivery release names an invalid agent attempt")
		}
		if _, err := tx.Exec(ctx, `INSERT INTO agent_job_operator_releases (tenant_id, job_id, attempt, release_id, released_at)
			VALUES ($1,$2,$3,$4,$5) ON CONFLICT (tenant_id, job_id, attempt) DO NOTHING`,
			r.TenantID, r.OutboxID, attempt, r.ReleaseID, r.At.UTC()); err != nil {
			return fmt.Errorf("store: record operator abandon of agent attempt: %w", err)
		}
	}
	return nil
}

// OperationApprovalApproversTx lists who approved the request and whether one
// approval was the requester's own under single-operator mode.
func (s *Store) OperationApprovalApproversTx(ctx context.Context, tx pgx.Tx, tenantID, requestID string) ([]string, bool, error) {
	rows, err := tx.Query(ctx, `SELECT approver, sole_operator FROM operation_approval_decisions
		WHERE tenant_id=$1 AND request_id=$2 AND decision='approve' ORDER BY approver LIMIT 1025`, tenantID, requestID)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	var approvers []string
	sole := false
	for rows.Next() {
		var approver string
		var s bool
		if err := rows.Scan(&approver, &s); err != nil {
			return nil, false, err
		}
		approvers = append(approvers, approver)
		sole = sole || s
	}
	if len(approvers) > 1024 {
		return nil, false, errors.New("store: operation approvals exceed review bound")
	}
	return approvers, sole, rows.Err()
}

// UncertainDeliveryPurpose says in plain words what a delivery was for, from
// its destination and, where the queued command names one, the object it
// concerned. It never invents: an unknown destination is named as it is.
func UncertainDeliveryPurpose(destination string, payload []byte) string {
	var base string
	switch {
	case strings.HasPrefix(destination, "connector."):
		base = "a certificate or secret delivery to a connector target"
	case strings.HasPrefix(destination, "secret.sync."):
		base = "a secret synchronization to an external store"
	case strings.HasPrefix(destination, "notification.") || strings.HasPrefix(destination, "webhook"):
		base = "a notification or webhook to a channel"
	case strings.HasPrefix(destination, "ca.") || strings.HasPrefix(destination, "external-ca."):
		base = "a request to a certificate authority"
	case strings.HasPrefix(destination, "revocation."):
		base = "a revocation publication"
	case strings.HasPrefix(destination, "endpoint."):
		base = "a host action carried out by an agent"
	case strings.HasPrefix(destination, "ticket.") || strings.HasPrefix(destination, "cmdb."):
		base = "an update to a ticketing or CMDB system"
	case strings.HasPrefix(destination, "managedkey."):
		base = "a managed-key command to a key provider"
	default:
		base = "a delivery to " + destination
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(payload, &fields) != nil {
		return base
	}
	var named []string
	for _, key := range []struct{ field, label string }{
		{"identity_id", "identity"}, {"certificate_id", "certificate"}, {"secret", "secret"}, {"secret_name", "secret"},
		{"channel", "channel"}, {"channel_id", "channel"}, {"target", "target"}, {"target_id", "target"},
	} {
		raw, ok := fields[key.field]
		if !ok {
			continue
		}
		var value string
		if json.Unmarshal(raw, &value) != nil || value == "" || len(value) > 128 {
			continue
		}
		named = append(named, key.label+" "+value)
	}
	if len(named) == 0 {
		return base
	}
	return base + " (" + strings.Join(named, ", ") + ")"
}
