// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

// CertificateAnswer is a person's word that the certificate in a destination's files,
// named by its SHA-256, is theirs.
type CertificateAnswer struct {
	CertificateSHA256 string
	// WordOnly says that the host could give no proof of the key when the person answered,
	// so the word stands alone. It is fixed then: a host that reports less later gains nothing.
	WordOnly bool
}

// TargetCertificateAnswer reads the last answer given about a destination, or the zero value.
func (s *Store) TargetCertificateAnswer(ctx context.Context, tenantID, targetID string) (CertificateAnswer, error) {
	var out CertificateAnswer
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT answered_certificate_sha256, answered_word_only FROM deployment_targets
			WHERE tenant_id = $1 AND id = $2`, tenantID, targetID).Scan(&out.CertificateSHA256, &out.WordOnly)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return CertificateAnswer{}, nil
	}
	return out, err
}

// ApplyTargetCertificateAnsweredTx keeps the newest answer on its destination.
func (s *Store) ApplyTargetCertificateAnsweredTx(ctx context.Context, tx pgx.Tx, tenantID, targetID string, answer CertificateAnswer) error {
	_, err := tx.Exec(ctx, `UPDATE deployment_targets SET answered_certificate_sha256 = $3, answered_word_only = $4
		WHERE tenant_id = $1 AND id = $2`, tenantID, targetID, answer.CertificateSHA256, answer.WordOnly)
	return err
}
