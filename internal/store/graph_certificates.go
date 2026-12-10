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
		certificates, err = collectGraphCertificates(rows)
		return err
	})
	return certificates, err
}

func collectGraphCertificates(rows pgx.Rows) ([]GraphCertificate, error) {
	var certificates graphRows[GraphCertificate]
	var c GraphCertificate
	_, err := pgx.ForEachRow(rows, []any{&c.ID, &c.Subject, &c.Fingerprint, &c.Issuer, &c.Serial, &c.Status, &c.OwnerID,
		&c.DeploymentLocation, &c.KeyOrigin, &c.KeyStorage, &c.KeyExportable, &c.KeyGeneratedBy,
		&c.NotAfter, &c.CertificateDER, &c.BrokerIssuance}, func() error {
		certificates.add(c)
		// The next scan owns its nullable evidence and byte slices.
		c = GraphCertificate{}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return certificates.rows(), nil
}

// GraphOwner and GraphDeploymentTarget carry the attributes the graph publishes.
// Contact details and deployment configuration stay in their source tables.
type GraphOwner struct {
	ID, Name string
	Kind     OwnerKind
}

type GraphDeploymentTarget struct {
	ID, Name, Type string
}

// GraphCredentialInventory groups credentials with their owners, issuers,
// deployment targets and binding evidence at one instant in the tenant.
type GraphCredentialInventory struct {
	Owners       []GraphOwner
	Issuers      []Issuer
	Targets      []GraphDeploymentTarget
	Identities   []GraphIdentity
	Certificates []GraphCertificate
	Bindings     []GraphCertificateBinding
}

// GraphCertificateBinding ties two inventory rows through retained issuance or delivery evidence.
type GraphCertificateBinding struct {
	CertificateID, IdentityID string
}

func (inventory *GraphCredentialInventory) readReferences(ctx context.Context, tx pgx.Tx, tenantID string) error {
	var batch pgx.Batch
	batch.Queue(`SELECT id::text, name, kind FROM owners WHERE tenant_id=$1 ORDER BY created_at, id`, tenantID).Query(func(rows pgx.Rows) error {
		var err error
		inventory.Owners, err = pgx.CollectRows(rows, pgx.RowToStructByPos[GraphOwner])
		return err
	})
	batch.Queue(listedIssuersSQL, tenantID).Query(func(rows pgx.Rows) error {
		var err error
		inventory.Issuers, err = collectListedIssuers(rows)
		return err
	})
	batch.Queue(`SELECT id::text, name, type FROM deployment_targets WHERE tenant_id=$1 ORDER BY created_at, id`, tenantID).Query(func(rows pgx.Rows) error {
		var err error
		inventory.Targets, err = pgx.CollectRows(rows, pgx.RowToStructByPos[GraphDeploymentTarget])
		return err
	})
	return tx.SendBatch(ctx, &batch).Close()
}

// ReadGraphCredentialInventory reads credentials and the records they reference
// under one tenant role and repeatable snapshot. A concurrent issuance and its
// owner become visible together.
func (s *Store) ReadGraphCredentialInventory(ctx context.Context, tenantID string, includeDER, includeAccess bool) (GraphCredentialInventory, error) {
	var inventory GraphCredentialInventory
	err := s.withTenantTxOptions(ctx, tenantID, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		return inventory.read(ctx, tx, tenantID, includeDER, includeAccess)
	})
	if err != nil {
		return GraphCredentialInventory{}, err
	}
	return inventory, nil
}

func (inventory *GraphCredentialInventory) read(ctx context.Context, tx pgx.Tx, tenantID string, includeDER, includeAccess bool) error {
	if err := inventory.readReferences(ctx, tx, tenantID); err != nil {
		return err
	}
	var err error
	inventory.Identities, err = listGraphIdentitiesTx(ctx, tx, tenantID)
	if err != nil {
		return err
	}
	rows, err := tx.Query(ctx, graphCertificateQuery, tenantID, ZeroUUID, nil, includeDER, includeAccess)
	if err != nil {
		return err
	}
	inventory.Certificates, err = collectGraphCertificates(rows)
	if err != nil || len(inventory.Certificates) == 0 {
		return err
	}
	// Both counts came from this tenant's current snapshot. A sparse inventory
	// can probe a few identity keys. Once certificates cover at least a quarter
	// of the identity count, read the eligible set in one pass. Below that
	// density a few index probes avoid scanning unrelated identities.
	bulkIdentities := 4*len(inventory.Certificates) >= len(inventory.Identities)
	return walkInventoryCertificateBindingsTx(ctx, tx, tenantID, bulkIdentities, func(certificateID, identityID string) error {
		inventory.Bindings = append(inventory.Bindings, GraphCertificateBinding{CertificateID: certificateID, IdentityID: identityID})
		return nil
	})
}
