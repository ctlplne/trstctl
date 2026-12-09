// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// GraphCertificate holds the inventory fields used to build credential nodes
// and their relationships. Full issuance responses and PEM chains stay in storage.
type GraphCertificate struct {
	ID, Subject, Fingerprint, Issuer, Serial, Status     string
	OwnerID                                              *string
	DeploymentLocation                                   string
	KeyOrigin, KeyStorage, KeyExportable, KeyGeneratedBy string
	NotAfter                                             *time.Time
	BrokerIssuance                                       *BrokerIssuance
	CertificateDER                                       []byte
}

// GraphCertificatesPage walks the same ordered inventory as ListCertificatesPage.
// Encoded certificates are needed only to match a stored private key's public
// key. Broker records are needed only for the caller's access graph.
func (s *Store) GraphCertificatesPage(ctx context.Context, tenantID, after string, limit int, includeDER, includeAccess bool) ([]GraphCertificate, error) {
	if limit < 1 || limit > 1000 {
		return nil, errors.New("store: graph certificate page requires a limit from 1 to 1000")
	}
	return s.graphCertificates(ctx, tenantID, after, &limit, includeDER, includeAccess)
}

// GraphCertificates reads the ordered inventory for a complete graph in one
// PostgreSQL snapshot. The query streams rows into the result slice.
func (s *Store) GraphCertificates(ctx context.Context, tenantID string, includeDER, includeAccess bool) ([]GraphCertificate, error) {
	return s.graphCertificates(ctx, tenantID, ZeroUUID, nil, includeDER, includeAccess)
}

const graphCertificateQuery = `SELECT id::text, subject, fingerprint, issuer, serial, status, owner_id::text,
			deployment_location, key_origin, key_storage, key_exportable, key_generated_by, not_after,
			CASE WHEN $4 THEN certificate_der END, CASE WHEN $5 THEN broker_issuance END
			FROM certificates WHERE tenant_id = $1 AND id > $2 ORDER BY certificates.id LIMIT $3`

func (s *Store) graphCertificates(ctx context.Context, tenantID, after string, limit *int, includeDER, includeAccess bool) ([]GraphCertificate, error) {
	var certificates []GraphCertificate
	err := s.tenantQuery(ctx, tenantID, graphCertificateQuery, []any{tenantID, after, limit, includeDER, includeAccess}, func(rows pgx.Rows) error {
		var err error
		certificates, err = pgx.AppendRows(certificates, rows, scanGraphCertificate)
		return err
	})
	return certificates, err
}

func scanGraphCertificate(rows pgx.CollectableRow) (GraphCertificate, error) {
	var c GraphCertificate
	err := rows.Scan(&c.ID, &c.Subject, &c.Fingerprint, &c.Issuer, &c.Serial, &c.Status, &c.OwnerID,
		&c.DeploymentLocation, &c.KeyOrigin, &c.KeyStorage, &c.KeyExportable, &c.KeyGeneratedBy,
		&c.NotAfter, &c.CertificateDER, &c.BrokerIssuance)
	return c, err
}

// GraphCredentialInventory groups each certificate with the identity and binding
// evidence visible at the same instant in the tenant's read model.
type GraphCredentialInventory struct {
	Identities   []GraphIdentity
	Certificates []GraphCertificate
	Bindings     []GraphCertificateBinding
}

// GraphCertificateBinding ties two inventory rows through retained issuance or delivery evidence.
type GraphCertificateBinding struct {
	CertificateID, IdentityID string
}

// ReadGraphCredentialInventory reads the three sides of an issuance under the
// same tenant role and repeatable snapshot. A new issuance becomes visible as
// a unit even when it commits while the reader is fetching certificates.
func (s *Store) ReadGraphCredentialInventory(ctx context.Context, tenantID string, includeDER, includeAccess bool) (GraphCredentialInventory, error) {
	var inventory GraphCredentialInventory
	err := s.withTenantTxOptions(ctx, tenantID, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		var err error
		inventory.Identities, err = listGraphIdentitiesTx(ctx, tx, tenantID)
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, graphCertificateQuery, tenantID, ZeroUUID, nil, includeDER, includeAccess)
		if err != nil {
			return err
		}
		inventory.Certificates, err = pgx.AppendRows(inventory.Certificates, rows, scanGraphCertificate)
		if err != nil || len(inventory.Certificates) == 0 {
			return err
		}
		return walkInventoryCertificateBindingsTx(ctx, tx, tenantID, func(certificateID, identityID string) error {
			inventory.Bindings = append(inventory.Bindings, GraphCertificateBinding{CertificateID: certificateID, IdentityID: identityID})
			return nil
		})
	})
	if err != nil {
		return GraphCredentialInventory{}, err
	}
	return inventory, nil
}
