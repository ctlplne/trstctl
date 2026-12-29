// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/crypto"
)

// HostAdoptedKeyPrefix begins the issuance key and the source of a certificate that a host
// found at the path where it installed ours.
const HostAdoptedKeyPrefix = "host-adopted:"

// IssuedHere reports whether trstctl signed the certificate or had it signed. A certificate
// that a host found on its disk, a scan saw or a person imported says nothing about who may
// have its names: whoever runs the host can have made it.
func (c Certificate) IssuedHere() bool {
	return c.IssuanceIdempotencyKey != "" && !strings.HasPrefix(c.IssuanceIdempotencyKey, HostAdoptedKeyPrefix)
}

// maxCertificatesOfIdentity bounds the certificates that are read to answer which names an
// identity has. The newest say it.
const maxCertificatesOfIdentity = 100

// CertificatesIssuedForIdentity returns the active certificates that were issued for this
// identity, newest first, and those of also that were, whatever their state. Its own command
// or job got them, or its own delivery installed them. The same owner and name on another
// certificate prove nothing: whoever makes an identity writes both. also holds certificate IDs.
func (s *Store) CertificatesIssuedForIdentity(ctx context.Context, tenantID, identityID string, also ...string) ([]Certificate, error) {
	also = slices.DeleteFunc(slices.Clone(also), func(id string) bool { return id == "" })
	return s.certificatesIssuedForIdentity(ctx, tenantID, identityID, false, also)
}

// EveryCertificateIssuedForIdentity is CertificatesIssuedForIdentity for every state: a
// certificate that ended or was revoked can still be the one that a renewal replaces.
func (s *Store) EveryCertificateIssuedForIdentity(ctx context.Context, tenantID, identityID string) ([]Certificate, error) {
	return s.certificatesIssuedForIdentity(ctx, tenantID, identityID, true, nil)
}

func (s *Store) certificatesIssuedForIdentity(ctx context.Context, tenantID, identityID string, everyState bool, also []string) ([]Certificate, error) {
	var out []Certificate
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		if err := agentCSRRefsForIdentityTx(ctx, tx, tenantID, identityID); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, certificatesOfIdentitySQL+` SELECT `+certificateColumns+` FROM certificates
			WHERE tenant_id=$1 AND id IN (SELECT bound.id FROM bound) AND ($5 OR status='active' OR id=ANY($3::uuid[]))
			ORDER BY id=ANY($3::uuid[]) DESC, created_at DESC, id DESC LIMIT $4`, tenantID, identityID, append([]string{}, also...), maxCertificatesOfIdentity, everyState)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var c Certificate
			if err := scanCertificate(rows, &c); err != nil {
				return err
			}
			if c.IssuedHere() {
				out = append(out, c)
			}
		}
		return rows.Err()
	})
	return out, err
}

// ApprovedNamesEvidence binds a request for approval to the certificate names that its
// approver reads.
func ApprovedNamesEvidence(names []string) string {
	sorted := make([]string, len(names))
	for i, name := range names {
		sorted[i] = strings.ToLower(name)
	}
	slices.Sort(sorted)
	return "certificate_names_sha256:" + crypto.SHA256Hex([]byte(strings.Join(slices.Compact(sorted), "\n")))
}

// ApprovesNames reports whether the approval was given for a certificate with exactly these
// names.
func (u OperationApprovalUse) ApprovesNames(names []string) bool {
	return len(names) > 0 && slices.Contains(u.EvidenceRefs, ApprovedNamesEvidence(names))
}
