// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/tenantview"
)

var ErrIssuanceRetryUnavailable = errors.New("store: first issuance is not eligible for retry")

// HasCompletedIdempotencyResult reads only existence. The receiver still opens
// and checks the exact protected binding before any signing operation.
func (s *Store) HasCompletedIdempotencyResult(ctx context.Context, tenantID, key string) (bool, error) {
	var found bool
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM idempotency_keys
			WHERE tenant_id=$1 AND key=$2 AND status='completed' AND request_binding<>'' AND octet_length(result)>0)`, tenantID, key).Scan(&found)
	})
	return found, err
}

// ClaimedVaultAttempts reads only claim presence for the requested tenant.
// The approval queue must never need access to stored issuer responses.
func (s *Store) ClaimedVaultAttempts(ctx context.Context, tenant string, keys []string) (map[string]bool, error) {
	if len(keys) == 0 {
		return nil, nil
	}
	claims := make(map[string]bool)
	err := s.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT key FROM idempotency_keys WHERE tenant_id=$1 AND key=ANY($2::text[]) AND request_binding='' AND status IN ('pending','completed')`, tenant, keys)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var k string
			if err := rows.Scan(&k); err != nil {
				return err
			}
			claims[k] = true
		}
		return rows.Err()
	})
	return claims, err
}

// FirstIssuanceRetryCommand is internal receiver evidence. Payload never leaves
// the service through the public retry response.
type FirstIssuanceRetryCommand struct {
	Identity        Identity
	IdentityVersion uint64
	RequestKey      string
	OutboxID        int64
	OutboxKey       string
	Payload         []byte
	Status          string
	Attempts        int
}

// A VaultRecoveryGrant authorizes reconciliation of one exhausted child
// outbox command. Use a tenant-scoped reference to the row. Never copy
// the external operation key or the Vault audit entry into the event.
type VaultRecoveryGrant struct {
	OutboxRef      int64  `json:"outbox_id"`
	Attempts       int    `json:"attempts"`
	PayloadSHA256  string `json:"payload_sha256"`
	EvidenceSHA256 string `json:"evidence_sha256"`
}

const (
	VaultSignedReceipt  = "vault_signed_receipt"
	VaultRefusalReceipt = "vault_refusal_receipt"
	VaultSecondReceipt  = "vault_retry_signed_receipt"
)

// VaultRecoveryBinding separates permission to read an existing certificate
// from permission to sign once after checking a refusal. Preserve the
// previous digest for already queued readbacks.
func VaultRecoveryBinding(kind, payload, evidence string) string {
	switch kind {
	case VaultSignedReceipt:
		return crypto.SHA256Hex([]byte(payload + evidence))
	case VaultRefusalReceipt, VaultSecondReceipt:
		return crypto.SHA256Hex([]byte(kind + ":" + payload + evidence))
	default:
		return ""
	}
}

// VaultRecoveryGrant reads the original child, including its retained
// at-most-once claim. A new issuer operation must never be constructed here.
func (s *Store) VaultRecoveryGrant(ctx context.Context, tenant, key, evidence string) (VaultRecoveryGrant, error) {
	var grant VaultRecoveryGrant
	var row int64
	var raw []byte
	err := s.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT o.id,o.attempts,o.payload FROM outbox o
    WHERE o.tenant_id=$1 AND o.destination='external-ca.issue' AND o.idempotency_key=$2 AND o.status='failed'
    AND EXISTS (SELECT 1 FROM idempotency_keys i WHERE i.tenant_id=$1 AND i.key='external-ca.issue:'||$2 AND i.status='pending' AND i.request_binding='')`, tenant, key).Scan(&row, &grant.Attempts, &raw)
	})
	if err != nil {
		return grant, err
	}
	grant.OutboxRef = tenantview.EncodeRef(tenant, tenantview.OutboxID, row)
	grant.PayloadSHA256 = crypto.SHA256Hex(raw)
	grant.EvidenceSHA256 = evidence
	return grant, nil
}

// The parent and child grants share a transaction. If an old grant is
// replayed after either attempt has moved on, neither budget is renewed.
func applyVaultRecovery(ctx context.Context, tx pgx.Tx, tenant string, receipt FirstIssuanceRetryReceipt) error {
	g := receipt.Vault
	if g == nil || g.OutboxRef < tenantview.RefBase || g.Attempts < 1 || g.Attempts >= 2147483647 || len(g.PayloadSHA256) != 64 || len(g.EvidenceSHA256) != 64 {
		return ErrIdempotencyConflict
	}
	row, ok := tenantview.DecodeRef(tenant, tenantview.OutboxID, g.OutboxRef)
	if !ok {
		return ErrIdempotencyConflict
	}
	var raw []byte
	err := tx.QueryRow(ctx, `SELECT payload FROM outbox WHERE tenant_id=$1 AND destination='external-ca.issue' AND id=$2
 AND status='failed' AND attempts=$3
 AND EXISTS (SELECT 1 FROM idempotency_keys i WHERE i.tenant_id=$1 AND i.key='external-ca.issue:'||outbox.idempotency_key AND i.status='pending' AND i.request_binding='') FOR UPDATE`, tenant, row, g.Attempts).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrIdempotencyConflict
	}
	if err != nil {
		return err
	}
	if crypto.SHA256Hex(raw) != g.PayloadSHA256 {
		return ErrIdempotencyConflict
	}
	tag, err := tx.Exec(ctx, `UPDATE outbox SET status='pending',next_attempt_at=$4,worker_id=NULL,lease_until=NULL,
 retry_attempt_limit=$3+1,vault_recovery_sha256=$5 WHERE tenant_id=$1 AND destination='external-ca.issue' AND id=$2 AND status='failed' AND attempts=$3`, tenant, row, g.Attempts, receipt.RequestedAt, VaultRecoveryBinding(receipt.ProofKind, g.PayloadSHA256, g.EvidenceSHA256))
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrIdempotencyConflict
	}
	return nil
}

// FirstIssuanceRetryReceipt is one immutable, bounded retry grant. An attempt
// consumes it by incrementing the ORIGINAL row's cumulative counter. Rebuilding
// this event cannot refund that attempt or change the receiver's command key.
type FirstIssuanceRetryReceipt struct {
	Vault      *VaultRecoveryGrant `json:"vault,omitempty"`
	EventID    string              `json:"event_id"`
	IdentityID string              `json:"identity_id"`
	RequestKey string              `json:"request_key"`
	// OutboxRef is the tenant's keyed reference for the original outbox row
	// (C0543), or the raw row ID in events written before. Resolve it with
	// tenantview.DecodeRef; the read model keeps the row ID.
	OutboxRef             int64     `json:"outbox_id"`
	OriginalPayloadSHA256 string    `json:"original_payload_sha256"`
	Attempts              int       `json:"attempts"`
	ProofKind             string    `json:"proof_kind"`
	Reason                string    `json:"reason"`
	RequestedAt           time.Time `json:"requested_at"`
}

// Lock order matches lifecycle commands: identity first, then its outbox row.
func (s *Store) FirstIssuanceRetryCommandTx(ctx context.Context, tx pgx.Tx, tenantID, identityID, requestKey string, lock bool) (FirstIssuanceRetryCommand, error) {
	var command FirstIssuanceRetryCommand
	requestKey = strings.TrimSpace(requestKey)
	if requestKey == "" || len(requestKey) > 256 {
		return command, ErrIssuanceRetryUnavailable
	}
	identity, version, err := s.IdentityApprovalTargetTx(ctx, tx, tenantID, identityID, lock)
	if err != nil {
		return command, err
	}
	command.Identity, command.IdentityVersion, command.RequestKey = identity, version, requestKey
	var transitions int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM identity_transitions
		WHERE tenant_id=$1 AND identity_id=$2 AND idempotency_key=$3
		AND event_type='identity.issued' AND from_state='requested' AND to_state='issued'`, tenantID, identityID, requestKey).Scan(&transitions); err != nil {
		return command, err
	}
	if transitions != 1 {
		return command, ErrIssuanceRetryUnavailable
	}
	query := `SELECT id,idempotency_key,payload,status,attempts FROM outbox
		WHERE tenant_id=$1 AND idempotency_key=$2 AND destination='ca.issue'`
	if lock {
		query += ` FOR UPDATE`
	}
	if err := tx.QueryRow(ctx, query, tenantID, "transition:"+requestKey).Scan(&command.OutboxID, &command.OutboxKey, &command.Payload, &command.Status, &command.Attempts); err != nil {
		return command, err
	}
	var body struct {
		IdentityID string `json:"identity_id"`
		To         string `json:"to"`
	}
	if json.Unmarshal(command.Payload, &body) != nil || body.IdentityID != identityID || body.To != "issued" {
		return command, ErrIdempotencyConflict
	}
	return command, nil
}

// ApplyFirstIssuanceRetryRequestedTx changes only bookkeeping for the exact
// retained command. Failed rows that have since consumed the grant, active
// leases, completed work, and retained-history rows already pruned are untouched.
func (s *Store) ApplyFirstIssuanceRetryRequestedTx(ctx context.Context, tx pgx.Tx, tenantID string, receipt FirstIssuanceRetryReceipt) error {
	outboxRow, rowOK := tenantview.DecodeRef(tenantID, tenantview.OutboxID, receipt.OutboxRef)
	if receipt.EventID == "" || receipt.IdentityID == "" || receipt.RequestKey == "" || !rowOK || receipt.Attempts < 1 || receipt.Attempts >= 2147483647 ||
		len(receipt.OriginalPayloadSHA256) != 64 || receipt.ProofKind == "" || receipt.RequestedAt.IsZero() {
		return fmt.Errorf("store: invalid first-issuance retry receipt")
	}
	switch receipt.ProofKind {
	case "recorded_certificate", "prepared_signing_operation", "external_issuer_result":
		if receipt.Vault != nil {
			return ErrIdempotencyConflict
		}
	case VaultSignedReceipt, VaultRefusalReceipt, VaultSecondReceipt:
		if receipt.Vault == nil {
			return ErrIdempotencyConflict
		}
	default:
		return fmt.Errorf("store: unknown first-issuance recovery proof")
	}
	var payload []byte
	err := tx.QueryRow(ctx, `SELECT payload FROM outbox WHERE tenant_id=$1 AND id=$2
		AND idempotency_key=$3 AND destination='ca.issue' FOR UPDATE`, tenantID, outboxRow, "transition:"+receipt.RequestKey).Scan(&payload)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if crypto.SHA256Hex(payload) != receipt.OriginalPayloadSHA256 {
		return ErrIdempotencyConflict
	}
	var command struct {
		IdentityID string `json:"identity_id"`
		To         string `json:"to"`
	}
	if json.Unmarshal(payload, &command) != nil || command.IdentityID != receipt.IdentityID || command.To != "issued" {
		return ErrIdempotencyConflict
	}
	tag, err := tx.Exec(ctx, `UPDATE outbox SET status='pending',next_attempt_at=$4,worker_id=NULL,lease_until=NULL,retry_attempt_limit=$3+1
		WHERE tenant_id=$1 AND id=$2 AND attempts=$3 AND status='failed'`, tenantID, outboxRow, receipt.Attempts, receipt.RequestedAt)
	if err != nil || tag.RowsAffected() == 0 || receipt.Vault == nil {
		return err
	}
	return applyVaultRecovery(ctx, tx, tenantID, receipt)
}
