// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"math/big"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/crypto"
)

// The revocation report (A245) reads, for one revoked certificate, the four
// places a revocation has to take hold: the CA's own record (what OCSP and the
// CRL answer from), the destinations it was delivered to, the endpoints that
// presented it, and the stops that end sessions already open. It writes
// nothing.

// RevocationCAEvidence is the built-in CA's record of the serial.
type RevocationCAEvidence struct {
	// Recorded reports a ca_issued_certs row for the serial; RevokedAt is set
	// once OCSP and the CRL treat it as revoked.
	Recorded  bool
	RevokedAt *time.Time
	// CRLNumber and CRLThisUpdate name the first CRL generated since the
	// revocation; zero when none has been.
	CRLNumber     int64
	CRLThisUpdate *time.Time
}

// RevocationDelivery is one destination the certificate was delivered to and
// what that destination received last.
type RevocationDelivery struct {
	Target          string
	DeliveredAt     time.Time
	LatestStatus    string
	LatestPrint     string
	LatestAt        time.Time
	LatestDetail    string
	LatestReceiptID string
}

// What a destination that received a certificate holds now.
const (
	DestinationReplaced      = "replaced"
	DestinationRemoved       = "removed"
	DestinationStillDeployed = "still_deployed"
	DestinationFailed        = "failed"
	// DestinationFilesChanged: the certificate was delivered and is presumably
	// still in memory, but its files on the host are not as they were left.
	DestinationFilesChanged = "files_changed"
)

// certificateRemovedStatusesSQL are the receipts of a host that serves the certificate no more.
const certificateRemovedStatusesSQL = `('containment_stopped', 'purged', 'taken_down', 'purge_absent', 'takedown_absent')`

// replacedByAnotherIdentitySQL holds for a receipt that put the certificate of another
// identity on the same destination: the replacement of a revoked identity is a new one.
func replacedByAnotherIdentitySQL(receipt, identityID, destination string) string {
	return `(` + receipt + `.identity_id IS DISTINCT FROM ` + identityID + ` AND ` + receipt + `.connector = ` + destination + `.connector
	   AND ` + receipt + `.destination IN ('connector.deploy', 'endpoint.renew', 'connector.rollback')
	   AND ` + receipt + `.status IN ('delivered', 'verified', 'rolled_back'))`
}

// Now says what the destination holds, from the last receipt that bears on it.
func (d RevocationDelivery) Now(fingerprint string) string {
	switch {
	case strings.HasSuffix(d.LatestStatus, "failed") || d.LatestStatus == "rollback_refused" || d.LatestStatus == "takedown_refused":
		return DestinationFailed
	case d.LatestPrint == fingerprint && (d.LatestStatus == "containment_stopped" || d.LatestStatus == "purged" ||
		d.LatestStatus == "taken_down" || d.LatestStatus == "purge_absent" || d.LatestStatus == "takedown_absent"):
		return DestinationRemoved
	case d.LatestPrint != "" && d.LatestPrint != fingerprint &&
		(d.LatestStatus == "delivered" || d.LatestStatus == "verified" || d.LatestStatus == "rolled_back"):
		return DestinationReplaced
	default:
		return DestinationStillDeployed
	}
}

// RevocationObservation is an endpoint's newest observation that bears on the
// certificate: it presented it, or was expected to.
type RevocationObservation struct {
	EndpointID          string
	Vantage             string
	Reached             bool
	Mismatch            string
	ObservedFingerprint string
	CheckedAt           time.Time
}

// RevocationStop is a signed host receipt that removed or stopped serving the
// certificate.
type RevocationStop struct {
	Target string
	Status string
	At     time.Time
}

// RevocationSessions is a host's newest count of one target's listener
// sessions, taken right after the verified deploy of Fingerprint (A245-L2):
// HeldByOlder connections are held by a process started before Since, the
// deploy's start; Unattributed by one the agent could not read.
type RevocationSessions struct {
	Target       string
	Fingerprint  string
	Established  int
	HeldByOlder  int
	Unattributed int
	Since        time.Time
	CheckedAt    time.Time
}

// RevocationEvidence is everything the report reads for one certificate.
type RevocationEvidence struct {
	CA           RevocationCAEvidence
	Deliveries   []RevocationDelivery
	Observations []RevocationObservation
	Stops        []RevocationStop
	Sessions     []RevocationSessions
}

// crlListsSerial reports whether the stored CRL names the hex serial. An
// unreadable list covers nothing.
func crlListsSerial(der []byte, serial string) bool {
	info, err := crypto.ParseCRL(der, nil)
	if err != nil {
		return false
	}
	want, ok := new(big.Int).SetString(strings.TrimPrefix(strings.ToLower(serial), "0x"), 16)
	if !ok {
		return false
	}
	for _, listed := range info.RevokedSerials {
		if got, ok := new(big.Int).SetString(listed, 16); ok && got.Cmp(want) == 0 {
			return true
		}
	}
	return false
}

type issuedSerialRecord struct {
	caID      string
	recorded  bool
	revokedAt *time.Time
}

// issuingAuthorityRecord finds the authority that recorded the serial. It asks
// the CA the caller expects first; a certificate from a private CA of the
// installation sits under that CA's own id, so it falls back to the tenant's
// other authorities. A leading zero in the serial does not hide it.
func issuingAuthorityRecord(ctx context.Context, tx pgx.Tx, tenantID, caID, serial string) (issuedSerialRecord, error) {
	canonical := strings.TrimLeft(strings.ToLower(strings.TrimPrefix(serial, "0x")), "0")
	if isUUIDText(caID) {
		var revokedAt *time.Time
		err := tx.QueryRow(ctx, `SELECT revoked_at FROM ca_issued_certs WHERE tenant_id = $1 AND ca_id = $2::uuid AND serial IN ($3, $4)`,
			tenantID, caID, serial, canonical).Scan(&revokedAt)
		if err == nil {
			return issuedSerialRecord{caID: caID, recorded: true, revokedAt: revokedAt}, nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return issuedSerialRecord{}, err
		}
	}
	var found issuedSerialRecord
	err := tx.QueryRow(ctx, `SELECT ca_id::text, revoked_at FROM ca_issued_certs
		WHERE tenant_id = $1 AND serial IN ($2, $3)
		ORDER BY revoked_at IS NULL, issued_at DESC LIMIT 1`,
		tenantID, serial, canonical).Scan(&found.caID, &found.revokedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return issuedSerialRecord{caID: caID}, nil
	}
	found.recorded = err == nil
	return found, err
}

// CertificateRevocationEvidence reads the evidence for one certificate of an
// identity. caID and serial name the CA's record; caID is the platform CA or
// empty when the certificate row does not say which authority issued it.
func (s *Store) CertificateRevocationEvidence(ctx context.Context, tenantID, identityID, caID, serial, fingerprint string, revokedAt time.Time) (RevocationEvidence, error) {
	var out RevocationEvidence
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		if serial != "" {
			found, err := issuingAuthorityRecord(ctx, tx, tenantID, caID, serial)
			if err != nil {
				return err
			}
			out.CA.Recorded, out.CA.RevokedAt, caID = found.recorded, found.revokedAt, found.caID
		}
		if out.CA.Recorded {
			if out.CA.RevokedAt != nil {
				// Name the first full or shard CRL generated since the
				// revocation that actually lists the serial. A delta CRL, or a
				// list stamped late that omits the serial, does not cover it
				// (M0089).
				crls, err := tx.Query(ctx, `SELECT crl_number, this_update, crl_der FROM ca_crls
					WHERE tenant_id = $1 AND ca_id = $2::uuid AND this_update >= $3
					  AND COALESCE(crl_kind, 'full') IN ('full', 'shard')
					ORDER BY crl_number ASC LIMIT 16`, tenantID, caID, *out.CA.RevokedAt)
				if err != nil {
					return err
				}
				for crls.Next() {
					var (
						number int64
						at     time.Time
						der    []byte
					)
					if err := crls.Scan(&number, &at, &der); err != nil {
						crls.Close()
						return err
					}
					if crlListsSerial(der, serial) {
						out.CA.CRLNumber, out.CA.CRLThisUpdate = number, &at
						break
					}
				}
				crls.Close()
				if err := crls.Err(); err != nil {
					return err
				}
			}
		}
		rows, err := tx.Query(ctx, `
			SELECT d.target, max(d.updated_at),
			       l.status, l.fingerprint, l.updated_at, l.detail, l.id::text
			  FROM connector_delivery_receipts d
			  CROSS JOIN LATERAL (
			        SELECT x.status, x.fingerprint, x.updated_at, x.detail, x.id
			          FROM connector_delivery_receipts x
			         WHERE x.tenant_id = d.tenant_id AND x.target = d.target
			           AND (x.identity_id = d.identity_id OR `+replacedByAnotherIdentitySQL("x", "d.identity_id", "d")+`)
			         ORDER BY x.updated_at DESC, x.id DESC LIMIT 1) l
			 WHERE d.tenant_id = $1 AND d.identity_id = $2::uuid AND d.fingerprint = $3
			   AND d.destination IN ('connector.deploy', 'endpoint.renew') AND d.status IN ('delivered', 'verified')
			 GROUP BY d.target, l.status, l.fingerprint, l.updated_at, l.detail, l.id
			 ORDER BY d.target LIMIT 100`, tenantID, identityID, fingerprint)
		if err != nil {
			return err
		}
		for rows.Next() {
			var d RevocationDelivery
			if err := rows.Scan(&d.Target, &d.DeliveredAt, &d.LatestStatus, &d.LatestPrint, &d.LatestAt, &d.LatestDetail, &d.LatestReceiptID); err != nil {
				rows.Close()
				return err
			}
			out.Deliveries = append(out.Deliveries, d)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		rows, err = tx.Query(ctx, `
			SELECT endpoint_id, vantage, reached, mismatch, observed_fingerprint, last_checked_at
			  FROM endpoint_verifications
			 WHERE tenant_id = $1 AND (observed_fingerprint = $2 OR expected_fingerprint = $2)
			 ORDER BY endpoint_id, vantage LIMIT 100`, tenantID, fingerprint)
		if err != nil {
			return err
		}
		for rows.Next() {
			var o RevocationObservation
			if err := rows.Scan(&o.EndpointID, &o.Vantage, &o.Reached, &o.Mismatch, &o.ObservedFingerprint, &o.CheckedAt); err != nil {
				rows.Close()
				return err
			}
			out.Observations = append(out.Observations, o)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		rows, err = tx.Query(ctx, `
			SELECT target, status, updated_at FROM connector_delivery_receipts
			 WHERE tenant_id = $1 AND identity_id = $2::uuid AND fingerprint = $3 AND updated_at >= $4
			   AND status IN ('containment_stopped', 'purged', 'taken_down')
			 ORDER BY updated_at DESC LIMIT 100`, tenantID, identityID, fingerprint, revokedAt)
		if err != nil {
			return err
		}
		for rows.Next() {
			var st RevocationStop
			if err := rows.Scan(&st.Target, &st.Status, &st.At); err != nil {
				rows.Close()
				return err
			}
			out.Stops = append(out.Stops, st)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		// A245-L2: each target's newest count of its listener's sessions.
		rows, err = tx.Query(ctx, `
			SELECT DISTINCT ON (target) target, fingerprint, established, held_by_older, unattributed, since, checked_at
			  FROM listener_session_observations
			 WHERE tenant_id = $1 AND identity_id = $2::uuid
			 ORDER BY target, checked_at DESC, id DESC LIMIT 100`, tenantID, identityID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var s RevocationSessions
			if err := rows.Scan(&s.Target, &s.Fingerprint, &s.Established, &s.HeldByOlder, &s.Unattributed, &s.Since, &s.CheckedAt); err != nil {
				return err
			}
			out.Sessions = append(out.Sessions, s)
		}
		return rows.Err()
	})
	return out, err
}

// isUUIDText reports whether s is a canonical UUID string.
func isUUIDText(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, c := range s {
		switch {
		case i == 8 || i == 13 || i == 18 || i == 23:
			if c != '-' {
				return false
			}
		case (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'):
		default:
			return false
		}
	}
	return true
}

// IdentityRevokedCertificates lists an identity's revoked certificates, bound
// by the same exact issuance or delivery evidence the revoke command follows,
// newest revocation first.
func (s *Store) IdentityRevokedCertificates(ctx context.Context, tenantID, identityID string, limit int) ([]Certificate, error) {
	if limit <= 0 || limit > 100 {
		limit = 100
	}
	var out []Certificate
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		if err := agentCSRRefsForIdentityTx(ctx, tx, tenantID, identityID); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, identityCertificatesSQL+` SELECT `+certificateColumns+` FROM certificates
   WHERE tenant_id=$1 AND status = 'revoked' AND id IN (SELECT bound.id FROM bound)
   ORDER BY revoked_at DESC NULLS LAST, id LIMIT $3`, tenantID, identityID, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var c Certificate
			if err := scanCertificate(rows, &c); err != nil {
				return err
			}
			out = append(out, c)
		}
		return rows.Err()
	})
	return out, err
}
