// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/servedstatus"
)

// TargetDelivered reports whether an agent or connector has put a certificate at this
// destination, so that the files there are ones trstctl wrote.
func (s *Store) TargetDelivered(ctx context.Context, tenantID, targetID string) (bool, error) {
	var delivered bool
	err := s.tenantQueryRow(ctx, tenantID, `SELECT EXISTS (SELECT 1 FROM connector_delivery_receipts
		 WHERE tenant_id = $1 AND bound_target_id = $2::uuid AND status = ANY($3::text[]))`,
		[]any{tenantID, targetID, []string{servedstatus.ConnectorDelivered, servedstatus.ConnectorVerified, servedstatus.ConnectorVerifyFailed}},
		func(row pgx.Row) error { return row.Scan(&delivered) })
	return delivered, err
}

// maxIssuerCertificates bounds how many certificates of one name are tried as an issuer.
const maxIssuerCertificates = 50

// The queries for an issuer certificate name what vouches for a row, never what does not:
// a host and a scanned server can put any certificate, under any name, into the inventory.
const (
	// A person imported it, or this installation signed it as a subordinate authority.
	vouchedIssuerSQL = `SELECT CASE WHEN octet_length(certificate_der) > 0 THEN certificate_der ELSE certificate_pem END, coalesce(imported, false)
		  FROM certificates
		 WHERE tenant_id = $1 AND subject = $2 AND (imported OR source = $4)
		   AND (octet_length(certificate_der) > 0 OR octet_length(certificate_pem) > 0)
		 ORDER BY id LIMIT $3`
	// The chain that a connected external CA returned with a certificate it issued.
	externalIssuerChainSQL = `SELECT certificate_pem
		  FROM certificates
		 WHERE tenant_id = $1 AND issuer = $2 AND issuing_external_ca_id <> '' AND octet_length(certificate_pem) > 0
		 ORDER BY created_at DESC, id LIMIT $3`
	maxExternalIssuerChains = 5
)

// What vouches for a certificate that is used to check an issuer's signature.
const (
	IssuerFromImport        = "imported_certificate"
	IssuerFromSubordinate   = "signed_subordinate"
	IssuerFromExternalChain = "external_ca_chain"
)

// VouchedCertificate is certificate bytes, one certificate or a PEM chain, and what
// vouches for them.
type VouchedCertificate struct {
	Raw    []byte
	Source string
}

// VouchedIssuerCertificates returns the recorded bytes that may hold the certificate of the
// issuer with this name: certificates that a person imported or that this installation
// signed as a subordinate authority, and the chains that a connected external CA returned.
func (s *Store) VouchedIssuerCertificates(ctx context.Context, tenantID, issuer string) ([]VouchedCertificate, error) {
	var out []VouchedCertificate
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, vouchedIssuerSQL, tenantID, issuer, maxIssuerCertificates, CertificateSourceCASigned)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var raw []byte
			var imported bool
			if err := rows.Scan(&raw, &imported); err != nil {
				return err
			}
			source := IssuerFromSubordinate
			if imported {
				source = IssuerFromImport
			}
			out = append(out, VouchedCertificate{Raw: raw, Source: source})
		}
		if err := rows.Err(); err != nil {
			return err
		}
		chains, err := tx.Query(ctx, externalIssuerChainSQL, tenantID, issuer, maxExternalIssuerChains)
		if err != nil {
			return err
		}
		defer chains.Close()
		for chains.Next() {
			var raw []byte
			if err := chains.Scan(&raw); err != nil {
				return err
			}
			out = append(out, VouchedCertificate{Raw: raw, Source: IssuerFromExternalChain})
		}
		return chains.Err()
	})
	return out, err
}

// CertificatesSeenAtDestination returns the certificates that somebody other than
// the host's own file scan has seen at a destination: what a scan of the network
// read at its address, and what was delivered before to the same files of the
// same agent. Newest first.
func (s *Store) CertificatesSeenAtDestination(ctx context.Context, tenantID, agentID string, paths []string, address string) ([]string, error) {
	var out []string
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT fingerprint FROM (
			SELECT f.fingerprint, f.last_seen_at AS seen FROM discovery_findings f
			 WHERE f.tenant_id = $1 AND f.kind = 'x509_certificate' AND f.ref = $4
			   AND f.source_id IN (SELECT id FROM discovery_sources WHERE tenant_id = $1 AND kind = 'network')
			UNION ALL
			SELECT r.fingerprint, r.created_at FROM connector_delivery_receipts r
			  JOIN deployment_targets t ON t.tenant_id = r.tenant_id AND t.id = r.bound_target_id
			 WHERE r.tenant_id = $1 AND r.status = ANY($5::text[]) AND t.config->>'required_agent_id' = $2
			   AND t.config->>'cert_path' = ANY($3::text[])
		) seen_there WHERE fingerprint <> '' ORDER BY seen DESC LIMIT $6`,
			tenantID, agentID, paths, address, []string{servedstatus.ConnectorDelivered, servedstatus.ConnectorVerified}, maxAgentFileCertificates)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, pgx.RowTo[string])
		return err
	})
	return out, err
}

// AgentFileCertificate is one certificate that an agent's own file scan reported.
type AgentFileCertificate struct {
	Fingerprint string
	Metadata    []byte
	Path        string
}

// maxAgentFileCertificates bounds the reports of one destination's files that are read.
const maxAgentFileCertificates = 200

// AgentFileCertificates returns what the file scan of one agent reported at any of the
// paths, newest first. Another host's report of the same path says nothing about this one.
func (s *Store) AgentFileCertificates(ctx context.Context, tenantID, agentName string, paths []string) ([]AgentFileCertificate, error) {
	var out []AgentFileCertificate
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT fingerprint, metadata, ref FROM discovery_findings
			 WHERE tenant_id = $1 AND kind = 'x509_certificate' AND ref = ANY($3::text[])
			   AND source_id IN (SELECT id FROM discovery_sources WHERE tenant_id = $1 AND kind = 'agent'
			         AND config->>'agent' = $2 AND config->>'source_kind' = 'filesystem')
			 ORDER BY last_seen_at DESC, id LIMIT $4`, tenantID, agentName, paths, maxAgentFileCertificates)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, pgx.RowToStructByPos[AgentFileCertificate])
		return err
	})
	return out, err
}
