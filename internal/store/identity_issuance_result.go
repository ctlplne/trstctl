// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/crypto/certinfo"
)

// IdentityIssuanceResult is a read of the exact accepted transition and its
// asynchronous certificate. Missing public material is not proof that its
// receiver command is still pending, or that the CA never signed anything.
type IdentityIssuanceResult struct {
	IdentityID  string
	RequestKey  string
	Certificate *Certificate
	Delivery    *IdentityIssuanceDelivery
}

// IdentityIssuanceDelivery exposes only safe bookkeeping from the exact
// accepted command. Only a closed local category may describe a failed attempt.
type IdentityIssuanceDelivery struct {
	Status      string
	Attempts    int
	Agent       bool
	FailureCode string
}

// Keep the common lookup as a plain equality. A generic plan cannot simplify a
// parameterized OR across legacy and agent CSR keys.
const (
	issuedCertificateSQL = `SELECT ` + certificateColumns + ` FROM certificates
            WHERE tenant_id = $1 AND issuance_idempotency_key <> '' AND issuance_idempotency_key = $2 ORDER BY id LIMIT 2`
	issuedByHostJobSQL = `SELECT ` + certificateColumns + ` FROM certificates
            WHERE tenant_id = $1 AND issuance_idempotency_key <> '' AND (issuance_idempotency_key = $2 OR
                ($3::text <> '' AND issuance_idempotency_key LIKE 'agentcsr:%' AND
                  (split_part(issuance_idempotency_key,':',2)=$3 OR
                    (split_part(issuance_idempotency_key,':',2)='v2' AND split_part(issuance_idempotency_key,':',3)=$4)))) ORDER BY id LIMIT 2`
)

// GetIdentityIssuanceResult never signs, drains work or replays the global log.
// The bounded reads run under the tenant's RLS, together as a rule. A certificate key is
// derived only after the identity's own immutable transition proves that key.
func (s *Store) GetIdentityIssuanceResult(ctx context.Context, tenantID, identityID, requestKey string) (IdentityIssuanceResult, error) {
	requestKey = strings.TrimSpace(requestKey)
	result := IdentityIssuanceResult{IdentityID: identityID, RequestKey: requestKey}
	if requestKey == "" || len(requestKey) > 256 {
		return result, fmt.Errorf("store: bounded issuance request key required")
	}
	// Read the certificate after delivery bookkeeping. A receiver that
	// records its public result before failing must still expose that leaf.
	key := "issue:transition:" + requestKey
	receiptArgs := []any{tenantID, "transition:" + requestKey, identityID}
	certificateArgs := []any{tenantID, key}
	ctx = s.WithUpcomingReads(ctx, tenantID, TenantRead{sql: issuanceReceiptsSQL, args: receiptArgs},
		TenantRead{sql: issuedCertificateSQL, args: certificateArgs})
	count := 0
	if err := s.tenantQuery(ctx, tenantID, `SELECT seq FROM identity_transitions
			WHERE tenant_id = $1 AND identity_id = $2 AND idempotency_key = $3
			  AND event_type = 'identity.issued' AND from_state = 'requested' AND to_state = 'issued'
			  AND idempotency_key <> ''
			ORDER BY seq LIMIT 2`, []any{tenantID, identityID, requestKey}, func(rows pgx.Rows) error {
		for rows.Next() {
			var seq int64
			if err := rows.Scan(&seq); err != nil {
				return err
			}
			count++
		}
		return rows.Err()
	}); err != nil {
		return result, err
	}
	if count == 0 {
		return result, pgx.ErrNoRows
	}
	if count != 1 {
		return result, ErrIdempotencyConflict
	}
	var hostJob int64
	if err := s.tenantQuery(ctx, tenantID, issuanceReceiptsSQL, receiptArgs, func(rows pgx.Rows) (err error) {
		result.Delivery, hostJob, err = readIssuanceReceipts(rows, identityID)
		return err
	}); err != nil {
		return result, err
	}
	query := issuedCertificateSQL
	if hostJob != 0 {
		legacy, ref := agentCSRJobKeyArgs(tenantID, hostJob)
		query, certificateArgs = issuedByHostJobSQL, []any{tenantID, key, legacy, ref}
	}
	err := s.tenantQuery(ctx, tenantID, query, certificateArgs, func(rows pgx.Rows) error {
		for rows.Next() {
			if result.Certificate != nil {
				return ErrIdempotencyConflict
			}
			var cert Certificate
			if err := scanCertificate(rows, &cert); err != nil {
				return err
			}
			if cert.IssuanceIdempotencyKey != key {
				if job, ok := AgentCSRJobID(tenantID, cert.IssuanceIdempotencyKey); !ok || job != hostJob {
					return ErrIdempotencyConflict
				}
			}
			result.Certificate = &cert
		}
		return rows.Err()
	})
	return result, err
}

// issuanceReceiptsSQL reads the CA command and its optional agent handoff in one
// snapshot. Each key has a separate indexed lookup and duplicate check. A host
// can still be waiting for a signature after the CA command reports delivery.
const issuanceReceiptsSQL = `(SELECT false, id, status, attempts, destination, payload, COALESCE(last_error,'') FROM outbox
        WHERE tenant_id=$1 AND idempotency_key=$2 LIMIT 2)
        UNION ALL
        (SELECT true, id, status, attempts, destination, NULL::bytea, COALESCE(last_error,'') FROM outbox
        WHERE tenant_id=$1 AND idempotency_key='host-issue:issue:' || $2 AND destination='endpoint.renew'
          AND required_agent_role IN ('host', 'host_led', 'network')
          AND convert_from(payload,'UTF8')::jsonb->>'identity_id'=$3::text LIMIT 2)`

func readIssuanceReceipts(rows pgx.Rows, identityID string) (*IdentityIssuanceDelivery, int64, error) {
	var parent, host *IdentityIssuanceDelivery
	var hostJob int64
	for rows.Next() {
		var delivery IdentityIssuanceDelivery
		var id int64
		var destination, reason string
		var payload []byte
		if err := rows.Scan(&delivery.Agent, &id, &delivery.Status, &delivery.Attempts, &destination, &payload, &reason); err != nil {
			return nil, 0, err
		}
		if delivery.Attempts < 0 {
			return nil, 0, ErrIdempotencyConflict
		}
		switch delivery.Status {
		case "pending", "processing", "delivered", "failed", "cancelled":
		default:
			return nil, 0, fmt.Errorf("store: unknown issuance delivery state")
		}
		delivery.FailureCode = signingAttemptCode(delivery.Status, reason, delivery.Agent)
		if delivery.Agent {
			if host != nil || id <= 0 {
				return nil, 0, ErrIdempotencyConflict
			}
			host, hostJob = &delivery, id
			continue
		}
		var command struct {
			IdentityID string `json:"identity_id"`
			To         string `json:"to"`
		}
		if parent != nil || json.Unmarshal(payload, &command) != nil || destination != "ca.issue" || command.IdentityID != identityID || command.To != "issued" {
			return nil, 0, ErrIdempotencyConflict
		}
		parent = &delivery
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	if host != nil {
		return host, hostJob, nil
	}
	return parent, 0, nil
}

// RetainedPublicCertificate makes retrieval and deployment agree on the exact public leaf. Retrieval
// remains available for audit even after a certificate expires or is revoked.
func (cert *Certificate) RetainedPublicCertificate() ([]byte, certinfo.Info, error) {
	if cert.IssuanceEventID == "" || len(cert.CertificateDER) == 0 || len(cert.CertificatePEM) == 0 {
		return nil, certinfo.Info{}, errors.New("the exact issuance has no retained public certificate result")
	}
	chain, err := certinfo.ParsePublicPEMChain(cert.CertificatePEM, cert.CertificateDER)
	if err != nil {
		return nil, certinfo.Info{}, errors.New("the retained public certificate envelope is invalid")
	}
	info, err := certinfo.Inspect(cert.CertificateDER)
	if err != nil || info.SHA256Fingerprint != cert.Fingerprint || info.SerialNumber != cert.Serial {
		return nil, certinfo.Info{}, errors.New("the retained certificate identity is inconsistent")
	}
	return chain, info, nil
}
