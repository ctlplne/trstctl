// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"strings"

	"github.com/jackc/pgx/v5"
	"trstctl.com/trstctl/internal/crypto/certinfo"
)

// CBOMCertificateKey is evidence from the tenant's certificate inventory.
// A retained leaf can establish a key and its size. A fingerprint-only import
// cannot establish either, and neither proves a TLS listener served the key.
type CBOMCertificateKey struct {
	CertificateID string `json:"certificate_id"`
	Fingerprint   string `json:"fingerprint"`
	Subject       string `json:"subject"`
	Status        string `json:"status"`
	Evidence      string `json:"evidence"`
	Algorithm     string `json:"algorithm,omitempty"`
	KeyBits       int    `json:"key_bits,omitempty"`
	// SignatureAlgorithm is the algorithm the issuer signed this leaf with.
	SignatureAlgorithm string `json:"signature_algorithm,omitempty"`
}

// CBOMEvidenceRecordedFacts says the key and its size were recorded when the
// certificate was observed, and the leaf itself is not retained.
const CBOMEvidenceRecordedFacts = "recorded_facts"

// CBOMCertificateKeysPage reads a bounded page of the existing event projection.
// This also covers certificates recorded before certificate-key reporting shipped.
func (s *Store) CBOMCertificateKeysPage(ctx context.Context, tenantID, afterID string, limit int) ([]CBOMCertificateKey, bool, error) {
	if limit < 1 || limit > MaxCBOMExportFindingsPerKind {
		return nil, false, errors.New("store: certificate key read exceeds its supported bound")
	}
	if afterID == "" {
		afterID = ZeroUUID
	}
	keys := make([]CBOMCertificateKey, 0, limit)
	more := false
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id::text, fingerprint, subject, status, CASE
     WHEN octet_length(certificate_der)>0 THEN certificate_der ELSE certificate_pem END,
     key_algorithm, key_bits, signature_algorithm
    FROM certificates WHERE tenant_id=$1 AND id>$2::uuid
    ORDER BY id LIMIT $3`, tenantID, afterID, limit+1)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			if len(keys) == limit {
				more = true
				break
			}
			var key CBOMCertificateKey
			var leaf []byte
			var recordedAlgorithm string
			if err := rows.Scan(&key.CertificateID, &key.Fingerprint, &key.Subject, &key.Status, &leaf,
				&recordedAlgorithm, &key.KeyBits, &key.SignatureAlgorithm); err != nil {
				return err
			}
			key.Evidence = "metadata_only"
			if key.KeyBits > 0 && recordedAlgorithm != "" {
				key.Algorithm, key.Evidence = recordedAlgorithm, CBOMEvidenceRecordedFacts
			} else {
				key.KeyBits, key.SignatureAlgorithm = 0, ""
			}
			if len(leaf) > 0 {
				key.Evidence = "unverified_leaf"
				info, err := certinfo.Inspect(leaf)
				if err == nil && strings.EqualFold(info.SHA256Fingerprint, key.Fingerprint) {
					key.Subject = info.Subject
					key.Algorithm, key.KeyBits, key.Evidence = info.KeyAlgorithm, info.PublicKeyBits, "verified_leaf"
					key.SignatureAlgorithm = info.SignatureAlgorithm
				}
			}
			keys = append(keys, key)
		}
		return rows.Err()
	})
	return keys, more, err
}
