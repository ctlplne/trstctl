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
// accepted command. Receiver payloads and diagnostics remain private.
type IdentityIssuanceDelivery struct {
	Status   string
	Attempts int
	Agent    bool
}

// GetIdentityIssuanceResult never signs, drains work or replays the global log.
// The bounded reads use the same tenant/RLS transaction. A certificate key is
// derived only after the identity's own immutable transition proves that key.
func (s *Store) GetIdentityIssuanceResult(ctx context.Context, tenantID, identityID, requestKey string) (IdentityIssuanceResult, error) {
	requestKey = strings.TrimSpace(requestKey)
	result := IdentityIssuanceResult{IdentityID: identityID, RequestKey: requestKey}
	if requestKey == "" || len(requestKey) > 256 {
		return result, fmt.Errorf("store: bounded issuance request key required")
	}
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT seq FROM identity_transitions
			WHERE tenant_id = $1 AND identity_id = $2 AND idempotency_key = $3
			  AND event_type = 'identity.issued' AND from_state = 'requested' AND to_state = 'issued'
			  AND idempotency_key <> ''
			ORDER BY seq LIMIT 2`, tenantID, identityID, requestKey)
		if err != nil {
			return err
		}
		count := 0
		for rows.Next() {
			var seq int64
			if err := rows.Scan(&seq); err != nil {
				rows.Close()
				return err
			}
			count++
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return err
		}
		if count == 0 {
			return pgx.ErrNoRows
		}
		if count != 1 {
			return ErrIdempotencyConflict
		}
		var delivery IdentityIssuanceDelivery
		var destination string
		var payload []byte
		var matches int
		err = tx.QueryRow(ctx, `SELECT status, attempts, destination, payload, count(*) OVER ()
			FROM (SELECT status, attempts, destination, payload FROM outbox
			      WHERE tenant_id=$1 AND idempotency_key=$2 LIMIT 2) AS receipts`,
			tenantID, "transition:"+requestKey).Scan(&delivery.Status, &delivery.Attempts, &destination, &payload, &matches)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if err == nil {
			if matches != 1 {
				return ErrIdempotencyConflict
			}
			var command struct {
				IdentityID string `json:"identity_id"`
				To         string `json:"to"`
			}
			if json.Unmarshal(payload, &command) != nil || destination != "ca.issue" || command.IdentityID != identityID || command.To != "issued" || delivery.Attempts < 0 {
				return ErrIdempotencyConflict
			}
			switch delivery.Status {
			case "pending", "processing", "delivered", "failed", "cancelled":
			default:
				return fmt.Errorf("store: unknown issuance delivery state")
			}
			result.Delivery = &delivery
		}
		// ca.issue may only have handed a request to a host. Its own
		// acknowledgement does not tell us whether the host CSR was signed.
		// Match the immutable command's child key and the same identity.
		var hostJob int64
		var hostDelivery IdentityIssuanceDelivery
		err = tx.QueryRow(ctx, `SELECT id,status,attempts,count(*) OVER () FROM outbox
			WHERE tenant_id=$1 AND idempotency_key=$2 AND destination='endpoint.renew'
			  AND required_agent_role IN ('host','network')
			  AND convert_from(payload,'UTF8')::jsonb->>'identity_id'=$3::text LIMIT 2`,
			tenantID, "host-issue:issue:transition:"+requestKey, identityID).Scan(&hostJob, &hostDelivery.Status, &hostDelivery.Attempts, &matches)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if err == nil {
			if matches != 1 || hostJob <= 0 || hostDelivery.Attempts < 0 {
				return ErrIdempotencyConflict
			}
			hostDelivery.Agent = true
			result.Delivery = &hostDelivery
		}
		// Read the certificate after delivery bookkeeping. A receiver that
		// records its public result before failing must still expose that leaf.
		var legacy string
		var ref *string
		if hostJob != 0 {
			legacy, ref = agentCSRJobKeyArgs(tenantID, hostJob)
		}
		rows, err = tx.Query(ctx, `SELECT `+certificateColumns+` FROM certificates
			WHERE tenant_id = $1 AND issuance_idempotency_key <> ''
			  AND (issuance_idempotency_key = $2 OR
			    ($3::text <> '' AND issuance_idempotency_key LIKE 'agentcsr:%' AND
			      (split_part(issuance_idempotency_key,':',2)=$3 OR
			        (split_part(issuance_idempotency_key,':',2)='v2' AND split_part(issuance_idempotency_key,':',3)=$4))))
			ORDER BY id LIMIT 2`, tenantID, "issue:transition:"+requestKey, legacy, ref)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			if result.Certificate != nil {
				return ErrIdempotencyConflict
			}
			var cert Certificate
			if err := scanCertificate(rows, &cert); err != nil {
				return err
			}
			if cert.IssuanceIdempotencyKey != "issue:transition:"+requestKey {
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
