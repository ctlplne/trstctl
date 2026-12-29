// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// OwnCACertificate is one certificate of a CA that the deployment signs for itself.
type OwnCACertificate struct {
	SignerHandle string // the signer's name for the CA's key
	Fingerprint  string // lowercase hex SHA-256 of DER
	DER          []byte
	NotAfter     time.Time
}

// RecordOwnCACertificate records a certificate once.
func (s *Store) RecordOwnCACertificate(ctx context.Context, c OwnCACertificate) error {
	if c.SignerHandle == "" || c.Fingerprint == "" || len(c.DER) == 0 || c.NotAfter.IsZero() {
		return errors.New("store: incomplete certificate of the deployment's own CA")
	}
	if _, err := s.pool.Exec(ctx,
		//trstctl:system-query — cross-tenant by design: the deployment's own public CA certificates, written when a control plane starts and before any tenant is known. The table has no tenant_id and holds no tenant data.
		`INSERT INTO public.own_ca_certificates (signer_handle, fingerprint, certificate, not_after)
		VALUES ($1, $2, $3, $4) ON CONFLICT (signer_handle, fingerprint) DO NOTHING`,
		c.SignerHandle, c.Fingerprint, c.DER, c.NotAfter.UTC()); err != nil {
		return fmt.Errorf("store: record the deployment's own CA certificate: %w", err)
	}
	return nil
}

// OwnCACertificates lists every certificate recorded for a signer handle, the one that
// runs longest first.
func (s *Store) OwnCACertificates(ctx context.Context, signerHandle string) ([]OwnCACertificate, error) {
	rows, err := s.pool.Query(ctx,
		//trstctl:system-query — cross-tenant by design: the deployment's own public CA certificates, read by the signer's name for the key. The table has no tenant_id and holds no tenant data.
		`SELECT signer_handle, fingerprint, certificate, not_after
		FROM public.own_ca_certificates WHERE signer_handle = $1 ORDER BY not_after DESC, fingerprint`, signerHandle)
	if err != nil {
		return nil, fmt.Errorf("store: read the deployment's own CA certificates: %w", err)
	}
	certificates, err := pgx.CollectRows(rows, pgx.RowToStructByPos[OwnCACertificate])
	if err != nil {
		return nil, fmt.Errorf("store: read the deployment's own CA certificates: %w", err)
	}
	return certificates, nil
}
