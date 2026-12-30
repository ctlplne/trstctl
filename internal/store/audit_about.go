// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// The most objects one audit selection "about" a name or an identifier
// resolves to. A name with thousands of short-lived certificates keeps its
// newest ones and says that older ones were left out; the audit scan that
// follows matches a bounded set of identifiers.
const (
	AuditAboutMaxIdentities   = 20
	AuditAboutMaxCertificates = 100
	AuditAboutMaxTargets      = 20
)

// What the asked-about text turned out to be.
const (
	AboutMatchedNothing     = ""
	AboutMatchedName        = "name"
	AboutMatchedIdentity    = "identity"
	AboutMatchedCertificate = "certificate"
	AboutMatchedSerial      = "serial"
	AboutMatchedFingerprint = "fingerprint"
)

// AuditAboutCertificate names one certificate by every identifier an audit
// record may carry for it.
type AuditAboutCertificate struct {
	ID          string
	Fingerprint string
	Serial      string
	createdAt   time.Time
}

// AuditAbout is what an audit selection about one thing resolves to in one
// tenant's read model. It holds identifiers only: no names, attributes or
// other values of the objects.
type AuditAbout struct {
	Matched      string // one of the AboutMatched* constants; empty when nothing is known
	IdentityIDs  []string
	Certificates []AuditAboutCertificate
	TargetIDs    []string
	// OwnerIDs are the owner records that the identities and certificates have now.
	OwnerIDs []string
	// The *Cut fields say that more objects than the limit exist; only the
	// newest ones are listed above.
	IdentitiesCut, CertificatesCut, TargetsCut bool
}

// auditAboutHiddenKinds are the identity kinds that hold secrets and keys the
// audit view keeps back. A selection about one never resolves them, so a name
// or ID cannot be used to find out that such a credential exists.
const auditAboutHiddenKinds = `('secret', 'api_key')`

var canonicalUUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// ResolveAuditAbout resolves one name, identity ID, certificate ID, serial or
// fingerprint in the tenant's read model to the identities, certificates and
// deployment targets that belong to it. Text that matches nothing resolves to
// an empty result, which is not an error. Every read is confined to the tenant
// by its transaction and names tenant_id, so another tenant's ID resolves to
// nothing, exactly as an unknown one does.
func (s *Store) ResolveAuditAbout(ctx context.Context, tenantID, about string) (AuditAbout, error) {
	about = strings.TrimSpace(about)
	var out AuditAbout
	if about == "" {
		return out, nil
	}
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		out, err = resolveAuditAbout(ctx, tx, tenantID, about)
		return err
	})
	return out, err
}

func resolveAuditAbout(ctx context.Context, tx pgx.Tx, tenantID, about string) (AuditAbout, error) {
	var (
		out        AuditAbout
		identities []string
		certs      []AuditAboutCertificate
		withTarget bool
		err        error
	)
	lowered := strings.ToLower(NormalizeCertificateQuery(about))
	switch {
	case canonicalUUID.MatchString(lowered):
		if identities, err = auditAboutIdentitiesByID(ctx, tx, tenantID, lowered); err != nil {
			return out, err
		}
		if certs, err = auditAboutCertificates(ctx, tx, `id = $2::uuid`, tenantID, lowered); err != nil {
			return out, err
		}
		switch {
		case len(identities) > 0:
			out.Matched, withTarget = AboutMatchedIdentity, true
		case len(certs) > 0:
			out.Matched = AboutMatchedCertificate
		}
	default:
		plain := strings.ReplaceAll(lowered, ":", "") // as openssl and browsers print it, perhaps with leading zeros
		certs, err = auditAboutCertificates(ctx, tx, `fingerprint = ANY($2::text[]) OR serial = ANY($2::text[])`, tenantID,
			[]string{lowered, plain, strings.TrimLeft(plain, "0")})
		if err != nil {
			return out, err
		}
		if len(certs) > 0 {
			out.Matched = AboutMatchedSerial
			if certs[0].Fingerprint == lowered || certs[0].Fingerprint == plain {
				out.Matched = AboutMatchedFingerprint
			}
			break
		}
		if identities, err = auditAboutIdentitiesByName(ctx, tx, tenantID, lowered); err != nil {
			return out, err
		}
		if certs, err = auditAboutCertificates(ctx, tx,
			`lower(subject) IN ($2, 'cn=' || $2) OR EXISTS (SELECT 1 FROM unnest(sans) AS n WHERE lower(n) = $2)`, tenantID, lowered); err != nil {
			return out, err
		}
		if len(identities) > 0 || len(certs) > 0 {
			out.Matched, withTarget = AboutMatchedName, true
		}
	}
	if out.Matched == AboutMatchedNothing {
		return out, nil
	}
	if len(identities) > 0 {
		// The certificates an identity went through, including the renewals
		// that no certificate row names by the identity's name.
		more, err := auditAboutCertificatesOfIdentities(ctx, tx, tenantID, identities)
		if err != nil {
			return out, err
		}
		certs = mergeAuditAboutCertificates(certs, more)
	}
	if out.Matched != AboutMatchedIdentity {
		found, err := auditAboutIdentitiesOfCertificates(ctx, tx, tenantID, certs)
		if err != nil {
			return out, err
		}
		identities = mergeStrings(identities, found)
	}
	if len(certs) > AuditAboutMaxCertificates {
		certs, out.CertificatesCut = certs[:AuditAboutMaxCertificates], true
	}
	if len(identities) > AuditAboutMaxIdentities {
		identities, out.IdentitiesCut = identities[:AuditAboutMaxIdentities], true
	}
	out.IdentityIDs, out.Certificates = identities, certs
	owners, err := auditAboutOwners(ctx, tx, tenantID, identities, certs)
	if err != nil {
		return out, err
	}
	out.OwnerIDs = owners
	if withTarget && len(identities) > 0 {
		if out.TargetIDs, err = auditAboutTargets(ctx, tx, tenantID, identities); err != nil {
			return out, err
		}
		if len(out.TargetIDs) > AuditAboutMaxTargets {
			out.TargetIDs, out.TargetsCut = out.TargetIDs[:AuditAboutMaxTargets], true
		}
	}
	return out, nil
}

func auditAboutIdentitiesByID(ctx context.Context, tx pgx.Tx, tenantID, id string) ([]string, error) {
	rows, err := tx.Query(ctx, `SELECT id::text FROM identities WHERE tenant_id = $1 AND id = $2::uuid AND kind NOT IN `+auditAboutHiddenKinds, tenantID, id)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// auditAboutIdentitiesByName reads one more than the limit so that a cut is
// visible, newest first.
func auditAboutIdentitiesByName(ctx context.Context, tx pgx.Tx, tenantID, lowerName string) ([]string, error) {
	rows, err := tx.Query(ctx, `SELECT id::text FROM identities
		 WHERE tenant_id = $1 AND lower(name) = $2 AND kind NOT IN `+auditAboutHiddenKinds+`
		 ORDER BY created_at DESC, id LIMIT $3`, tenantID, lowerName, AuditAboutMaxIdentities+1)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// auditAboutCertificates reads the tenant's certificates that satisfy where,
// newest first, one more than the limit. where is a fixed predicate over $2.
func auditAboutCertificates(ctx context.Context, tx pgx.Tx, where, tenantID string, arg any) ([]AuditAboutCertificate, error) {
	rows, err := tx.Query(ctx, `SELECT id::text, fingerprint, serial, created_at FROM certificates
		 WHERE tenant_id = $1 AND (`+where+`)
		 ORDER BY created_at DESC, id LIMIT $3`, tenantID, arg, AuditAboutMaxCertificates+1)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (AuditAboutCertificate, error) {
		var c AuditAboutCertificate
		err := row.Scan(&c.ID, &c.Fingerprint, &c.Serial, &c.createdAt)
		return c, err
	})
}

// auditAboutCertificatesOfIdentities follows the same evidence as the
// certificate-to-identity bindings in the other direction: the certificate an
// issue or renewal transition asked for, and the certificates delivered for the
// identity. Each side takes the newest rows first and stops one past the limit.
func auditAboutCertificatesOfIdentities(ctx context.Context, tx pgx.Tx, tenantID string, identityIDs []string) ([]AuditAboutCertificate, error) {
	rows, err := tx.Query(ctx, `SELECT id::text, fingerprint, serial, created_at FROM (
		   (SELECT c.id, c.fingerprint, c.serial, c.created_at
		      FROM identity_transitions t
		      JOIN certificates c ON c.tenant_id = t.tenant_id
		       AND c.issuance_idempotency_key = CASE t.event_type
		             WHEN 'identity.issued' THEN 'issue:transition:' || t.idempotency_key
		             ELSE 'renew:transition:' || t.idempotency_key END
		     WHERE t.tenant_id = $1 AND t.identity_id = ANY($2::uuid[])
		       AND t.event_type IN ('identity.issued', 'identity.renewing') AND t.idempotency_key <> ''
		     ORDER BY t.seq DESC LIMIT $3)
		   UNION
		   (SELECT c.id, c.fingerprint, c.serial, c.created_at
		      FROM connector_delivery_receipts r
		      JOIN certificates c ON c.tenant_id = r.tenant_id AND c.fingerprint = r.fingerprint
		     WHERE r.tenant_id = $1 AND r.identity_id = ANY($2::uuid[])
		     ORDER BY r.created_at DESC LIMIT $3)
		 ) found ORDER BY created_at DESC, id LIMIT $3`, tenantID, identityIDs, AuditAboutMaxCertificates+1)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (AuditAboutCertificate, error) {
		var c AuditAboutCertificate
		err := row.Scan(&c.ID, &c.Fingerprint, &c.Serial, &c.createdAt)
		return c, err
	})
}

func auditAboutIdentitiesOfCertificates(ctx context.Context, tx pgx.Tx, tenantID string, certs []AuditAboutCertificate) ([]string, error) {
	ids := make([]string, 0, len(certs))
	for _, c := range certs {
		ids = append(ids, c.ID)
	}
	bound := make(map[string][]string, len(ids))
	if err := readCertificateBindings(ctx, tx, tenantID, ids, bound); err != nil {
		return nil, err
	}
	var out []string
	for _, id := range ids {
		out = mergeStrings(out, bound[id])
	}
	return out, nil
}

func auditAboutOwners(ctx context.Context, tx pgx.Tx, tenantID string, identityIDs []string, certs []AuditAboutCertificate) ([]string, error) {
	ids := make([]string, 0, len(certs))
	for _, c := range certs {
		ids = append(ids, c.ID)
	}
	rows, err := tx.Query(ctx, `SELECT owner_id::text FROM identities WHERE tenant_id = $1 AND id = ANY($2::uuid[]) AND owner_id IS NOT NULL
		 UNION SELECT owner_id::text FROM certificates WHERE tenant_id = $1 AND id = ANY($3::uuid[]) AND owner_id IS NOT NULL
		 ORDER BY 1`, tenantID, identityIDs, ids)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

func auditAboutTargets(ctx context.Context, tx pgx.Tx, tenantID string, identityIDs []string) ([]string, error) {
	// Closing a site removes the live destination. Its revisions still attest
	// to the tenant's target ID. Validate the bounded set of identity attributes
	// before the UUID cast and probe by tenant and ID, without reading configs.
	rows, err := tx.Query(ctx, `WITH candidates AS (
        SELECT CASE WHEN (i.attributes->>'deployment_target_id') ~ $4
                    THEN (i.attributes->>'deployment_target_id')::uuid END AS id
          FROM identities i
         WHERE i.tenant_id = $1 AND i.id = ANY($2::uuid[])
    )
    SELECT DISTINCT c.id::text FROM candidates c
     WHERE c.id IS NOT NULL AND (
        EXISTS (SELECT 1 FROM deployment_targets d WHERE d.tenant_id = $1 AND d.id = c.id)
        OR EXISTS (SELECT 1 FROM deployment_target_revisions r WHERE r.tenant_id = $1 AND r.target_id = c.id)
     )
     ORDER BY 1 LIMIT $3`, tenantID, identityIDs, AuditAboutMaxTargets+1, canonicalUUID.String())
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

func mergeAuditAboutCertificates(a, b []AuditAboutCertificate) []AuditAboutCertificate {
	seen := make(map[string]struct{}, len(a)+len(b))
	var out []AuditAboutCertificate
	for _, list := range [][]AuditAboutCertificate{a, b} {
		for _, c := range list {
			if _, dup := seen[c.ID]; !dup {
				seen[c.ID] = struct{}{}
				out = append(out, c)
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].createdAt.After(out[j].createdAt) })
	return out
}

func mergeStrings(a, b []string) []string {
	seen := make(map[string]struct{}, len(a)+len(b))
	var out []string
	for _, list := range [][]string{a, b} {
		for _, v := range list {
			if _, dup := seen[v]; !dup {
				seen[v] = struct{}{}
				out = append(out, v)
			}
		}
	}
	return out
}
