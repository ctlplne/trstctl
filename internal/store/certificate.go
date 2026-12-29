// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/crypto/certinfo"
)

// CertificateSourceProtocolRA is the Source of the installation's own SCEP and
// CMP registration-authority certificates. trstctl owns and rotates them.
const CertificateSourceProtocolRA = "protocol-ra"

// CertificateSourceCASigned is the Source of a CA certificate that a managed CA
// signed for a key held outside trstctl. Every query that treats Source "issued" as
// a certificate that trstctl renews and delivers must not take it: trstctl cannot
// do either for a key it does not hold.
const CertificateSourceCASigned = "ca-signed"

// Certificate is an inventoried certificate's metadata (F1). It is keyed within a
// tenant by its fingerprint, so re-ingesting the same certificate refreshes the
// existing row rather than duplicating it.
type Certificate struct {
	ID       string
	TenantID string
	// CAID is not stored on the inventory row. Served issuance sets it so the
	// certificate.recorded event can also rebuild the OCSP/CRL responder row.
	CAID         string
	OwnerID      *string
	Subject      string
	SANs         []string
	Issuer       string
	Serial       string
	Fingerprint  string
	KeyAlgorithm string
	// KeyBits is the public key size (the RSA modulus, the curve, 256 for Ed25519) and
	// SignatureAlgorithm the one the issuer signed with. Zero and empty mean unknown.
	KeyBits            int
	SignatureAlgorithm string
	NotBefore          *time.Time
	NotAfter           *time.Time
	// ValidityAnchor is the actual clock selected when the issuing crypto
	// boundary constructed this leaf. Nil means unknown; CreatedAt cannot
	// substitute for it. It survives later observations of this fingerprint.
	ValidityAnchor     *time.Time
	DeploymentLocation string
	Source             string
	// IssuingExternalCAID is set only from the authenticated external issuance
	// event and survives later observations of the same fingerprint.
	IssuingExternalCAID string
	// ObservationOnly binds an import operation independently of its operator-
	// supplied source label. It travels in the event, not the inventory row.
	ObservationOnly bool
	CertificateDER  []byte
	CertificatePEM  []byte
	// IssuanceEventID is the immutable lifecycle certificate event. Source is
	// current observation provenance and may legitimately become import.
	IssuanceEventID        string
	IssuanceResponse       []byte
	IssuanceIdempotencyKey string
	IssuanceRequestBinding string
	BrokerIssuance         *BrokerIssuance
	// KeyOrigin, KeyStorage, KeyExportable and KeyGeneratedBy record where this
	// certificate's private key was generated and what holds it (epic B5).
	// Empty means UNRECORDED, which is a distinct answer from any observation —
	// a certificate found by a network scan has an origin nobody watched.
	KeyOrigin      string
	KeyStorage     string
	KeyExportable  string
	KeyGeneratedBy string
	// KeyOriginDerivation and KeyOriginProofEventID are set when KeyOrigin was
	// derived from the certificate's retained issuance event instead of being
	// recorded at issuance (owner decision 2026-10-24): the rule
	// (custody.DerivationRule) and the event that proves it. A recorded origin
	// always replaces a derived one; a derived one never replaces a recorded one.
	KeyOriginDerivation   string
	KeyOriginProofEventID string
	// EnrollmentProtocol is the enrollment path that issued the certificate
	// (api, acme, est, scep, cmp, agent, ...), as its front end named it to the
	// profile check (A244-L4). Empty means unrecorded: issued before the path
	// was kept, or observed or imported rather than enrolled here. The first
	// recorded path stays.
	EnrollmentProtocol string
	// Imported marks a certificate that a person imported. It is written by the projection
	// and stays set, so that a later scan of the same certificate does not take it away.
	Imported bool
	// IssuanceProfile is the certificate profile that the enrollment protocol applied. Empty
	// means unknown.
	IssuanceProfile string
	// ReplacedAtAddress, ReplacedAt and ReplacedByFingerprint say that a scan read another
	// certificate at the address where this one was served, so this one is not served there any
	// more. They stay empty for a certificate that trstctl replaced itself.
	ReplacedAtAddress     string
	ReplacedAt            *time.Time
	ReplacedByFingerprint string
	// ProposedOwnerID is the owner of the certificate that this one replaced at an address. It
	// is a proposal until a person accepts it; the certificate has no owner meanwhile.
	ProposedOwnerID *string
	// ObservedBy, ObservedKind and LastSeenAt are provenance (epic C3): which
	// source last confirmed this certificate exists, of what kind, and when.
	//
	// LastSeenAt is nil for a certificate nothing has observed — typically one
	// this control plane issued and no scan has since found. That is a real and
	// common state, and it must not read as "verified recently": an inventory
	// row with no observation behind it is evidence of an issuance, not
	// evidence of a deployment.
	ObservedBy   string
	ObservedKind string
	LastSeenAt   *time.Time
	CreatedAt    time.Time

	// Lifecycle bookkeeping (S4.5). Status is one of active, superseded,
	// revoked. ReplacesID links a rotation's successor to the credential it
	// supersedes. The timestamps make renewal and alerting idempotent.
	Status     string
	ReplacesID *string
	// RetiresIDs names earlier certificates that this recording retires with its
	// predecessor: ones signed for a host that never installed them. The event carries
	// them, not the row, so a replay retires the same certificates.
	RetiresIDs       []string
	RevokedAt        *time.Time
	RevocationReason string
	RenewedAt        *time.Time
	AlertedAt        *time.Time
}

// IssuedCertificateRecovery is the durable public result and authenticated
// command binding for one external-CA issuance. The certificate chain is public;
// no key material is stored here.
type IssuedCertificateRecovery struct {
	CertificatePEM []byte
	Response       []byte
	Serial         string
	Issuer         string
	NotAfter       *time.Time
	RequestBinding string
}

// CertificateHealthSnapshot is the tenant-scoped estate-wide read model for
// certificate expiry and origin posture. It includes certificates recorded from
// served issuance, manual import, and discovery sources; callers should not treat
// source="issued" as the only inventory denominator.
type CertificateHealthSnapshot struct {
	GeneratedAt     time.Time
	Summary         CertificateHealthSummary
	ExpiryBuckets   []CertificateExpiryBucket
	SourceBreakdown []CertificateSourceHealth
	Expiring        []Certificate
}

type CertificateHealthSummary struct {
	Total  int
	Active int
	// ExpectedEphemeral counts active lifecycle records whose immutable
	// issuance key marks expiry as the intended outcome, not renewal work
	// (CertificateExpectedEphemeralExpiry).
	ExpectedEphemeral int
	Revoked           int
	Superseded        int
	// NotFound counts certificates that no scan finds any more and TrustAnchor the roots that
	// hosts trust. Neither is in Active.
	NotFound    int
	TrustAnchor int
	Expired     int
	Expiring7d  int
	Expiring30d int
	// Expiring7dRenewing and Expiring30dRenewing are the part of those counts that renews
	// by itself and is not late, so nobody has to act on it.
	Expiring7dRenewing  int
	Expiring30dRenewing int
	Expiring90d         int
	// Long-horizon counts (H5). The dashboard used to stop at 90 days and call
	// everything past it "later", which is the right resolution for a leaf and
	// useless for a CA: a root expiring in 30 months reads identically to one
	// expiring in 30 years. These are cumulative, like the shorter windows above.
	Expiring180d        int
	Expiring1y          int
	Expiring2y          int
	Expiring3y          int
	ExternalSourceCount int
	ImportedCount       int
	DiscoveredCount     int
	UnknownExpiryCount  int
}

type CertificateExpiryBucket struct {
	Name  string
	Count int
}

type CertificateSourceHealth struct {
	Source      string
	Count       int
	External    bool
	Expired     int
	Expiring30d int
}

// UpsertCertificate inserts or refreshes a certificate by (tenant, fingerprint),
// returning it with its id and created_at. Tenant-scoped (RLS-enforced).
func (s *Store) UpsertCertificate(ctx context.Context, c Certificate) (Certificate, error) {
	sans := c.SANs
	if sans == nil {
		sans = []string{}
	}
	certDER := c.CertificateDER
	if certDER == nil {
		certDER = []byte{}
	}
	certPEM := c.CertificatePEM
	if certPEM == nil {
		certPEM = []byte{}
	}
	issuanceResponse := c.IssuanceResponse
	if issuanceResponse == nil {
		issuanceResponse = []byte{}
	}
	err := s.WithTenant(ctx, c.TenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx,
			`INSERT INTO certificates
			        (id, tenant_id, owner_id, subject, sans, issuer, serial, fingerprint,
			         key_algorithm, not_before, not_after, deployment_location, source,
			         certificate_der, certificate_pem, issuance_response,
			         issuance_idempotency_key, issuance_request_binding,
			         key_origin, key_storage, key_exportable, key_generated_by,
			         observed_by, observed_kind, last_seen_at)
			 VALUES (gen_random_uuid(), $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23, $24)
			 ON CONFLICT (tenant_id, fingerprint) DO UPDATE
			    SET owner_id = EXCLUDED.owner_id, subject = EXCLUDED.subject, sans = EXCLUDED.sans,
			        issuer = EXCLUDED.issuer, serial = EXCLUDED.serial, key_algorithm = EXCLUDED.key_algorithm,
			        not_before = EXCLUDED.not_before, not_after = EXCLUDED.not_after,
			        deployment_location = EXCLUDED.deployment_location, source = EXCLUDED.source,
			        certificate_der = CASE WHEN octet_length(EXCLUDED.certificate_der) > 0 THEN EXCLUDED.certificate_der ELSE certificates.certificate_der END,
			        certificate_pem = CASE WHEN octet_length(EXCLUDED.certificate_pem) > 0 THEN EXCLUDED.certificate_pem ELSE certificates.certificate_pem END,
			        issuance_response = CASE WHEN octet_length(EXCLUDED.issuance_response) > 0 THEN EXCLUDED.issuance_response ELSE certificates.issuance_response END,
			        issuance_idempotency_key = CASE WHEN EXCLUDED.issuance_idempotency_key <> '' THEN EXCLUDED.issuance_idempotency_key ELSE certificates.issuance_idempotency_key END,
			        issuance_request_binding = CASE WHEN EXCLUDED.issuance_request_binding <> '' THEN EXCLUDED.issuance_request_binding ELSE certificates.issuance_request_binding END,
			        -- Custody is recorded at ISSUANCE and never overwritten by a
			        -- later observation (B5). A discovery scan re-upserting this
			        -- fingerprint knows nothing about where the key was made, and
			        -- letting it blank the recorded origin would quietly turn an
			        -- audit fact into an unknown. A row that has custody keeps it.
			        key_origin = CASE WHEN EXCLUDED.key_origin <> '' THEN EXCLUDED.key_origin ELSE certificates.key_origin END,
			        -- A recorded origin replaces a derived one, so the
			        -- derivation that described the old value goes with it.
			        key_origin_derivation = CASE WHEN EXCLUDED.key_origin <> '' THEN '' ELSE certificates.key_origin_derivation END,
			        key_origin_proof_event_id = CASE WHEN EXCLUDED.key_origin <> '' THEN '' ELSE certificates.key_origin_proof_event_id END,
			        key_storage = CASE WHEN EXCLUDED.key_storage <> '' THEN EXCLUDED.key_storage ELSE certificates.key_storage END,
			        key_exportable = CASE WHEN EXCLUDED.key_exportable <> '' THEN EXCLUDED.key_exportable ELSE certificates.key_exportable END,
			        key_generated_by = CASE WHEN EXCLUDED.key_generated_by <> '' THEN EXCLUDED.key_generated_by ELSE certificates.key_generated_by END,
			        -- C3: provenance MOVES FORWARD on re-observation, unlike
			        -- custody, which is fixed at issuance. A scan finding this
			        -- certificate again is exactly the event last_seen_at
			        -- exists to record. An upsert carrying no observation (a
			        -- re-issue, a status change) leaves the previous one
			        -- standing rather than blanking it.
			        observed_by   = CASE WHEN EXCLUDED.observed_by   <> '' THEN EXCLUDED.observed_by   ELSE certificates.observed_by END,
			        observed_kind = CASE WHEN EXCLUDED.observed_kind <> '' THEN EXCLUDED.observed_kind ELSE certificates.observed_kind END,
			        last_seen_at  = CASE WHEN EXCLUDED.last_seen_at IS NOT NULL THEN EXCLUDED.last_seen_at ELSE certificates.last_seen_at END
			 RETURNING id::text, created_at`,
			c.TenantID, c.OwnerID, c.Subject, sans, c.Issuer, c.Serial, c.Fingerprint,
			c.KeyAlgorithm, c.NotBefore, c.NotAfter, c.DeploymentLocation, c.Source,
			certDER, certPEM, issuanceResponse, c.IssuanceIdempotencyKey, c.IssuanceRequestBinding,
			c.KeyOrigin, c.KeyStorage, c.KeyExportable, c.KeyGeneratedBy,
			c.ObservedBy, c.ObservedKind, c.LastSeenAt).
			Scan(&c.ID, &c.CreatedAt)
	})
	c.SANs = sans
	c.CertificateDER = certDER
	c.CertificatePEM = certPEM
	c.IssuanceResponse = issuanceResponse
	return c, err
}

// CertificateHealth returns a bounded estate-wide expiry/health dashboard. All
// counts are computed from tenant-scoped certificate inventory rows under RLS
// (AN-1). Total and lifecycle-status counts retain every record. Actionable
// expiry excludes certificates issued by the JIT approval path because their
// short TTL is intentional; a separate bucket keeps the active partition whole.
// Revoked and superseded predecessors remain in inventory, but cannot create
// new expiry work for an operator.
func (s *Store) CertificateHealth(ctx context.Context, tenantID string, now time.Time, expiringLimit int) (CertificateHealthSnapshot, error) {
	if expiringLimit <= 0 || expiringLimit > 100 {
		expiringLimit = 25
	}
	now = now.UTC()
	soon7 := now.Add(7 * 24 * time.Hour)
	soon30 := now.Add(30 * 24 * time.Hour)
	soon90 := now.Add(90 * 24 * time.Hour)
	// The long-horizon boundaries (H5). "later" keeps its name and its place at
	// the end of the active-certificate partition, but it now means "beyond
	// three years" rather than
	// "beyond ninety days" — the 90-day ceiling is exactly what hid multi-year CA
	// expiry. The buckets remain a partition, so a consumer summing them still
	// gets the active count.
	soon180 := now.Add(180 * 24 * time.Hour)
	soon1y := now.Add(365 * 24 * time.Hour)
	soon2y := now.Add(2 * 365 * 24 * time.Hour)
	soon3y := now.Add(3 * 365 * 24 * time.Hour)
	snap := CertificateHealthSnapshot{
		GeneratedAt: now,
		ExpiryBuckets: []CertificateExpiryBucket{
			{Name: "expired"},
			{Name: "expiring_7d"},
			{Name: "expiring_30d"},
			{Name: "expiring_90d"},
			{Name: "expiring_180d"},
			{Name: "expiring_1y"},
			{Name: "expiring_2y"},
			{Name: "expiring_3y"},
			{Name: "later"},
			{Name: "unknown"},
			{Name: "expected_ephemeral"},
		},
	}
	lasting := lastingSQL("certificates")
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx,
			`SELECT
			    COUNT(*),
			    COUNT(*) FILTER (WHERE status = 'active'),
			    COUNT(*) FILTER (WHERE status = 'active' AND NOT `+lasting+`),
			    COUNT(*) FILTER (WHERE status = 'revoked'),
			    COUNT(*) FILTER (WHERE status = 'superseded'),
			    COUNT(*) FILTER (WHERE status = 'not_found'),
			    COUNT(*) FILTER (WHERE status = 'trust_anchor'),
			    COUNT(*) FILTER (WHERE status = 'active' AND `+lasting+` AND not_after IS NOT NULL AND not_after < $2),
			    COUNT(*) FILTER (WHERE status = 'active' AND `+lasting+` AND not_after IS NOT NULL AND not_after >= $2 AND not_after < $3),
			    COUNT(*) FILTER (WHERE status = 'active' AND `+lasting+` AND not_after IS NOT NULL AND not_after >= $2 AND not_after < $4),
			    COUNT(*) FILTER (WHERE status = 'active' AND `+lasting+` AND not_after IS NOT NULL AND not_after >= $2 AND not_after < $5),
			    COUNT(*) FILTER (WHERE COALESCE(source, '') <> 'issued'),
			    COUNT(*) FILTER (WHERE COALESCE(source, '') IN ('import', 'manual', 'manual-ui') OR source LIKE 'switching:%'),
			    COUNT(*) FILTER (WHERE COALESCE(source, '') LIKE 'discovery:%'),
			    COUNT(*) FILTER (WHERE status = 'active' AND `+lasting+` AND not_after IS NULL),
			    COUNT(*) FILTER (WHERE status = 'active' AND `+lasting+` AND not_after IS NOT NULL AND not_after >= $2 AND not_after < $6),
			    COUNT(*) FILTER (WHERE status = 'active' AND `+lasting+` AND not_after IS NOT NULL AND not_after >= $2 AND not_after < $7),
			    COUNT(*) FILTER (WHERE status = 'active' AND `+lasting+` AND not_after IS NOT NULL AND not_after >= $2 AND not_after < $8),
			    COUNT(*) FILTER (WHERE status = 'active' AND `+lasting+` AND not_after IS NOT NULL AND not_after >= $2 AND not_after < $9),
			    COUNT(*) FILTER (WHERE status = 'active' AND `+lasting+` AND not_after IS NOT NULL AND not_after >= $9)
			   FROM certificates
			  WHERE tenant_id = $1`,
			tenantID, now, soon7, soon30, soon90, soon180, soon1y, soon2y, soon3y).
			Scan(
				&snap.Summary.Total,
				&snap.Summary.Active,
				&snap.Summary.ExpectedEphemeral,
				&snap.Summary.Revoked,
				&snap.Summary.Superseded,
				&snap.Summary.NotFound,
				&snap.Summary.TrustAnchor,
				&snap.Summary.Expired,
				&snap.Summary.Expiring7d,
				&snap.Summary.Expiring30d,
				&snap.Summary.Expiring90d,
				&snap.Summary.ExternalSourceCount,
				&snap.Summary.ImportedCount,
				&snap.Summary.DiscoveredCount,
				&snap.Summary.UnknownExpiryCount,
				&snap.Summary.Expiring180d,
				&snap.Summary.Expiring1y,
				&snap.Summary.Expiring2y,
				&snap.Summary.Expiring3y,
				&snap.ExpiryBuckets[8].Count,
			); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `
			WITH `+needsActionWithSQL(2, estateWide)+`, active AS (
			  SELECT c.not_after, (served.fingerprint IS NOT NULL OR `+clientRenewedSQL+`) AS renews, `+certificateNeedsActionSQL(2)+` AS needs_action
			    FROM certificates c `+certificateRenewalJoinSQL+`
			   WHERE c.tenant_id = $1 AND c.status = 'active' AND `+lastingSQL("c")+` AND c.not_after >= $2 AND c.not_after < $4)
			SELECT count(*) FILTER (WHERE renews AND NOT needs_action AND not_after < $3), count(*) FILTER (WHERE renews AND NOT needs_action)
			  FROM active`, tenantID, now, soon7, soon30).
			Scan(&snap.Summary.Expiring7dRenewing, &snap.Summary.Expiring30dRenewing); err != nil {
			return err
		}
		// Each bucket is the slice between its boundary and the previous one, so
		// the partition sums to active certificates. Historical status counts
		// remain separate from the actionable expiry denominator.
		snap.ExpiryBuckets[0].Count = snap.Summary.Expired
		snap.ExpiryBuckets[1].Count = snap.Summary.Expiring7d
		snap.ExpiryBuckets[2].Count = snap.Summary.Expiring30d - snap.Summary.Expiring7d
		snap.ExpiryBuckets[3].Count = snap.Summary.Expiring90d - snap.Summary.Expiring30d
		snap.ExpiryBuckets[4].Count = snap.Summary.Expiring180d - snap.Summary.Expiring90d
		snap.ExpiryBuckets[5].Count = snap.Summary.Expiring1y - snap.Summary.Expiring180d
		snap.ExpiryBuckets[6].Count = snap.Summary.Expiring2y - snap.Summary.Expiring1y
		snap.ExpiryBuckets[7].Count = snap.Summary.Expiring3y - snap.Summary.Expiring2y
		snap.ExpiryBuckets[9].Count = snap.Summary.UnknownExpiryCount
		snap.ExpiryBuckets[10].Count = snap.Summary.ExpectedEphemeral
		for i := 2; i <= 7; i++ {
			if snap.ExpiryBuckets[i].Count < 0 {
				snap.ExpiryBuckets[i].Count = 0
			}
		}

		rows, err := tx.Query(ctx,
			`SELECT COALESCE(NULLIF(source, ''), 'unknown') AS source,
			        COUNT(*),
			        COUNT(*) FILTER (WHERE status = 'active' AND `+lasting+` AND not_after IS NOT NULL AND not_after < $2),
			        COUNT(*) FILTER (WHERE status = 'active' AND `+lasting+` AND not_after IS NOT NULL AND not_after >= $2 AND not_after < $3)
			   FROM certificates
			  WHERE tenant_id = $1
			  GROUP BY COALESCE(NULLIF(source, ''), 'unknown')
			  ORDER BY COUNT(*) DESC, source`,
			tenantID, now, soon30)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var row CertificateSourceHealth
			if err := rows.Scan(&row.Source, &row.Count, &row.Expired, &row.Expiring30d); err != nil {
				return err
			}
			row.External = certificateSourceExternal(row.Source)
			snap.SourceBreakdown = append(snap.SourceBreakdown, row)
		}
		if err := rows.Err(); err != nil {
			return err
		}

		expiringRows, err := tx.Query(ctx,
			`SELECT `+certificateColumns+`
			   FROM certificates
			  WHERE tenant_id = $1 AND status = 'active'
			    AND `+lasting+`
			    AND not_after IS NOT NULL AND not_after < $2
			  ORDER BY not_after, certificates.id LIMIT $3`,
			tenantID, soon90, expiringLimit)
		if err != nil {
			return err
		}
		defer expiringRows.Close()
		for expiringRows.Next() {
			var c Certificate
			if err := scanCertificate(expiringRows, &c); err != nil {
				return err
			}
			snap.Expiring = append(snap.Expiring, c)
		}
		return expiringRows.Err()
	})
	return snap, err
}

func certificateSourceExternal(source string) bool {
	source = strings.TrimSpace(strings.ToLower(source))
	return source == "" || source != "issued"
}

// CertificateExpectedEphemeralExpiry reports whether a certificate is meant to end: a
// just-in-time one, one that a workload got after it proved itself, or a brokered agent's
// credential (endingIssuance). It follows the issuance command rather than
// mutable observation source. A later scan must not turn an intentionally
// expiring credential into renewal work, nor can a user-supplied source
// label suppress a normal certificate's expiry alarm.
func CertificateExpectedEphemeralExpiry(c Certificate) bool {
	return hasKeyPrefix(c.IssuanceIdempotencyKey, endingIssuance)
}

// ImportStart recovers the start of a CSV or JSON leaf from its exact public
// bytes. Older imports retained the signed leaf and expiry but omitted its
// start. Never infer one from the import date or from a different certificate.
func (c Certificate) ImportStart() *time.Time {
	if c.NotBefore != nil || len(c.CertificateDER) == 0 || !strings.HasPrefix(c.Source, "switching:") {
		return c.NotBefore
	}
	info, err := certinfo.InspectDER(c.CertificateDER)
	if err != nil || info.SHA256Fingerprint != c.Fingerprint ||
		(c.NotAfter != nil && !c.NotAfter.Equal(info.NotAfter)) {
		return nil
	}
	return &info.NotBefore
}

// certificateColumns is every column scanCertificate reads, in its order.
//
// One list, because the alternative is what this replaced: eight copies across
// three files, each of which had to be found and edited whenever a column was
// added. Missing one is not a compile error — it is a 500 on a read path, at
// runtime, in whichever query nobody exercised locally. The list and the scan
// that consumes it now sit together, and a column added to one without the
// other fails the store tests immediately.
const certificateColumns = `id::text, tenant_id::text, owner_id::text, subject, sans, issuer, serial,
        fingerprint, key_algorithm, not_before, not_after, deployment_location, source,
        certificate_der, issuance_idempotency_key, certificate_pem, created_at,
        status, replaces_id::text, revoked_at, revocation_reason, renewed_at, alerted_at,
        key_origin, key_storage, key_exportable, key_generated_by,
        observed_by, observed_kind, last_seen_at, issuance_request_binding, broker_issuance, issuance_event_id, validity_anchor, issuing_external_ca_id,
        key_origin_derivation, key_origin_proof_event_id, enrollment_protocol,
        key_bits, signature_algorithm, issuance_profile,
        replaced_at_address, replaced_at, replaced_by_fingerprint, proposed_owner_id::text`

// certificateListColumns is certificateColumns for a page of the inventory. No list answer
// carries the PEM text, the largest column of a row; FillLeafFacts reads it only where the
// row holds no DER, so it travels for those rows alone.
var certificateListColumns = strings.Replace(certificateColumns, "certificate_pem,",
	"CASE WHEN octet_length(certificate_der) > 0 THEN NULL ELSE certificate_pem END,", 1)

func scanCertificate(row pgx.Row, c *Certificate) error {
	if err := row.Scan(&c.ID, &c.TenantID, &c.OwnerID, &c.Subject, &c.SANs, &c.Issuer, &c.Serial,
		&c.Fingerprint, &c.KeyAlgorithm, &c.NotBefore, &c.NotAfter, &c.DeploymentLocation, &c.Source,
		&c.CertificateDER, &c.IssuanceIdempotencyKey, &c.CertificatePEM, &c.CreatedAt,
		&c.Status, &c.ReplacesID, &c.RevokedAt, &c.RevocationReason, &c.RenewedAt, &c.AlertedAt,
		// B5: custody, recorded at issuance. Every read goes through here, so
		// the three SELECTs that share this helper stay in step by construction.
		&c.KeyOrigin, &c.KeyStorage, &c.KeyExportable, &c.KeyGeneratedBy,
		// C3: provenance. Which source last confirmed this certificate exists,
		// and when — distinct from created_at, which only says when trstctl
		// first recorded it.
		&c.ObservedBy, &c.ObservedKind, &c.LastSeenAt, &c.IssuanceRequestBinding, &c.BrokerIssuance, &c.IssuanceEventID, &c.ValidityAnchor, &c.IssuingExternalCAID,
		// Owner decision 2026-10-24: an origin derived from the retained
		// issuance event, and the rule and event that prove it.
		&c.KeyOriginDerivation, &c.KeyOriginProofEventID,
		// A244-L4: the enrollment path that issued it.
		&c.EnrollmentProtocol,
		&c.KeyBits, &c.SignatureAlgorithm, &c.IssuanceProfile,
		&c.ReplacedAtAddress, &c.ReplacedAt, &c.ReplacedByFingerprint, &c.ProposedOwnerID); err != nil {
		return err
	}
	c.FillLeafFacts()
	return nil
}

// FillLeafFacts takes the names, the key size and the signature algorithm from the
// retained leaf for what the row does not hold, so a row recorded before they were
// kept answers like a new one. It changes nothing when the row holds no leaf.
func (c *Certificate) FillLeafFacts() {
	// The size and the algorithm are kept together with the names, so a row that has
	// both was filled already. A certificate without names is not read again each time.
	if c.KeyBits > 0 && c.SignatureAlgorithm != "" {
		return
	}
	raw := c.CertificateDER
	if len(raw) == 0 {
		raw = c.CertificatePEM
	}
	if len(raw) == 0 {
		return
	}
	info, err := certinfo.Inspect(raw)
	if err != nil || !strings.EqualFold(info.SHA256Fingerprint, c.Fingerprint) {
		return
	}
	if c.KeyBits == 0 {
		c.KeyBits = info.PublicKeyBits
	}
	if c.SignatureAlgorithm == "" {
		c.SignatureAlgorithm = info.SignatureAlgorithm
	}
	if len(c.SANs) == 0 {
		c.SANs = info.Names()
	}
}

// GetCertificate loads a certificate in its tenant context.
func (s *Store) GetCertificate(ctx context.Context, tenantID, id string) (Certificate, error) {
	var c Certificate
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return scanCertificate(tx.QueryRow(ctx,
			`SELECT `+certificateColumns+`
			   FROM certificates WHERE tenant_id = $1 AND id = $2`, tenantID, id), &c)
	})
	return c, err
}

// CertificateExists reports whether the tenant's inventory already contains a
// certificate matching the given fingerprint, or the given issuer-and-serial
// pair. CT monitoring (F17) uses it to separate expected issuance (already
// inventoried) from shadow IT: a CT entry is matched by fingerprint when it is
// the final certificate, and by issuer+serial when it is a precertificate
// (whose fingerprint differs from the certificate eventually issued). Empty
// inputs never match, so an all-empty query cannot report everything as known.
func (s *Store) CertificateExists(ctx context.Context, tenantID, fingerprint, issuer, serial string) (bool, error) {
	var exists bool
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx,
			`SELECT EXISTS (
			    SELECT 1 FROM certificates
			     WHERE tenant_id = $1
			       AND ( ($2 <> '' AND fingerprint = $2)
			          OR ($3 <> '' AND $4 <> '' AND issuer = $3 AND serial = $4) )
			 )`, tenantID, fingerprint, issuer, serial).Scan(&exists)
	})
	return exists, err
}

// ListActiveIssuedCertificatesForIdentity returns the active, internally-issued
// certificates that belong to an identity, matched by the identity's owner and
// its name appearing as a DNS SAN. The served mint sets owner_id =
// identity.owner, an issuance key, and DNS SAN = identity.name. A later scan
// may change source to discovery without erasing that issuance key (the subject is
// stored as the full DN "CN=<name>", so the name is matched against the SANs, not
// the subject string). The served revocation handler uses it to find the cert(s)
// to revoke when an identity transitions to revoked. Only active certs are
// returned, so a superseded or already-revoked row is left untouched. Tenant
// scoped under RLS (AN-1).
func (s *Store) ListActiveIssuedCertificatesForIdentity(ctx context.Context, tenantID, ownerID, name string) ([]Certificate, error) {
	var out []Certificate
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`SELECT `+certificateColumns+`
			   FROM certificates
			  WHERE tenant_id = $1 AND owner_id = $2 AND $3 = ANY(sans)
			    AND (source = 'issued' OR issuance_idempotency_key <> '') AND status = 'active'
			  ORDER BY created_at, id`,
			tenantID, ownerID, name)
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

// ListActiveIssuedCertificatesForIssuerIdentities returns, in one tenant
// transaction, the active issued certificates of every live identity recorded
// against the issuer (the same identity statuses ListRevocableIdentitiesByIssuer
// reads), matched by owner and DNS SAN as ListActiveIssuedCertificatesForIdentity
// does. It replaces one transaction per identity (C0332). At most limit rows
// come back; a caller that gets limit rows treats the answer as incomplete.
func (s *Store) ListActiveIssuedCertificatesForIssuerIdentities(ctx context.Context, tenantID, issuerID string, limit int) ([]Certificate, error) {
	var out []Certificate
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`SELECT `+certificateColumns+`
			   FROM certificates
			  WHERE tenant_id = $1 AND status = 'active'
			    AND (source = 'issued' OR issuance_idempotency_key <> '')
			    AND EXISTS (SELECT 1 FROM identities i
			                 WHERE i.tenant_id = $1 AND i.issuer_id::text = $2
			                   AND i.status = ANY($3)
			                   AND i.owner_id = certificates.owner_id
			                   AND i.name = ANY(certificates.sans))
			  ORDER BY created_at, id
			  LIMIT $4`,
			tenantID, issuerID, []string{"issued", "deployed", "renewing", "renewal_failed"}, limit)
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

// ListCertificatesByIssuanceIdempotencyKey returns certificates recorded by the
// same served issuance attempt. The key is projected from certificate.recorded
// events, so a retry after a crash can recover the already-minted result before
// reaching the signer again (CORRECT-001).
func (s *Store) ListCertificatesByIssuanceIdempotencyKey(ctx context.Context, tenantID, key string) ([]Certificate, error) {
	if key == "" {
		return nil, nil
	}
	var out []Certificate
	err := s.tenantQuery(ctx, tenantID, `SELECT `+certificateColumns+`
		FROM certificates
		WHERE tenant_id = $1 AND issuance_idempotency_key = $2 AND issuance_idempotency_key <> ''
		ORDER BY created_at, id`, []any{tenantID, key}, func(rows pgx.Rows) error {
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

// IssuedCertificateRecorded reports whether the certificate with this serial was
// recorded under this issuance key.
func (s *Store) IssuedCertificateRecorded(ctx context.Context, tenantID, key, serial string) (bool, error) {
	if key == "" || serial == "" {
		return false, nil
	}
	var recorded bool
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM certificates
			WHERE tenant_id = $1 AND issuance_idempotency_key = $2 AND issuance_idempotency_key <> '' AND serial = $3)`,
			tenantID, key, serial).Scan(&recorded)
	})
	return recorded, err
}

// GetIssuedCertificateRecovery returns the single projected result for an
// issuance key. More than one row fails closed because a supposedly idempotent
// command cannot have two authoritative certificates.
func (s *Store) GetIssuedCertificateRecovery(ctx context.Context, tenantID, key string) (IssuedCertificateRecovery, error) {
	var out IssuedCertificateRecovery
	if key == "" {
		// ErrNoRows would tell the issuer it may proceed with a new signing.
		return out, fmt.Errorf("%w: certificate recovery requires an issuance key", ErrIdempotencyConflict)
	}
	// The partial issuance index excludes uncorrelated inventory. State its
	// predicate explicitly so PostgreSQL can use it even with a generic plan.
	err := s.tenantQuery(ctx, tenantID, `SELECT certificate_pem, issuance_response, serial, issuer, not_after, issuance_request_binding
		FROM certificates
		WHERE tenant_id = $1 AND issuance_idempotency_key = $2 AND issuance_idempotency_key <> ''
		ORDER BY created_at, id LIMIT 2`, []any{tenantID, key}, func(rows pgx.Rows) error {
		count := 0
		for rows.Next() {
			count++
			if count > 1 {
				return fmt.Errorf("%w: issuance key has multiple certificate results", ErrIdempotencyConflict)
			}
			if err := rows.Scan(&out.CertificatePEM, &out.Response, &out.Serial, &out.Issuer, &out.NotAfter, &out.RequestBinding); err != nil {
				return err
			}
		}
		if err := rows.Err(); err != nil {
			return err
		}
		if count == 0 {
			return pgx.ErrNoRows
		}
		return nil
	})
	return out, err
}

// ListCertificatesPage returns up to limit certificates using keyset pagination
// (SPINE-006). The cursor is (afterNotAfter, afterID); pass ZeroUUID/nil for the
// first page.
//
// When expiringBefore is non-nil it returns only certificates whose not_after is
// before it, ordered by (not_after, id) and keyset on that pair, so the query rides
// the (tenant_id, not_after, id) expiry index (migration 0022) instead of scanning
// the primary key and discarding non-matching rows. When expiringBefore is nil it
// returns all certificates ordered by id, keyset on id alone (the plain page rides
// the primary key). Tenant-scoped under RLS (AN-1).
func (s *Store) ListCertificatesPage(ctx context.Context, tenantID, afterID string, afterNotAfter *time.Time, limit int, expiringBefore *time.Time) ([]Certificate, error) {
	return s.SearchCertificatesPage(ctx, tenantID, afterID, afterNotAfter, limit, nil, expiringBefore, "")
}

// SearchCertificatesPage applies a case-insensitive literal metadata search
// before keyset pagination, within the same tenant/RLS boundary. Empty search
// preserves the existing unfiltered and expiry-index query plans. Public
// certificate material, custody receipts and issuance responses are not searched.
func (s *Store) SearchCertificatesPage(ctx context.Context, tenantID, afterID string, afterNotAfter *time.Time, limit int, expiringFrom, expiringBefore *time.Time, query string) ([]Certificate, error) {
	return s.SearchOrderedCertificatesPage(ctx, tenantID, afterID, afterNotAfter, limit, expiringFrom, expiringBefore, query, "", nil, "")
}

// opensslLabel matches the words that openssl prints before a serial number or
// a fingerprint, such as "serial=" and "sha256 Fingerprint=".
var opensslLabel = regexp.MustCompile(`(?i)^\s*(serial|(sha-?(1|224|256|384|512)|md5)\s+fingerprint)\s*=\s*`)

// NormalizeCertificateQuery trims a certificate search and drops the label that
// openssl prints in front of a serial number or a fingerprint, so that a pasted
// line finds the certificate. Colons and case are handled by the search itself.
func NormalizeCertificateQuery(query string) string {
	query = strings.TrimSpace(query)
	if stripped := opensslLabel.ReplaceAllString(query, ""); stripped != query {
		return strings.TrimSpace(stripped)
	}
	return query
}

// validCertificateStatusFilter accepts no filter or one stored certificate status.
func validCertificateStatusFilter(status string) bool {
	switch status {
	case "", "active", "superseded", "revoked", CertificateNotFound, CertificateTrustAnchor:
		return true
	}
	return false
}

// certificateSearchClause is the search condition on the query at the parameter
// position. The only formatted value is that position, never operator input. strpos
// treats percent, underscore, quotes and backslashes literally. openssl prints a
// serial number in whole bytes, which can begin with a zero that is not stored, and
// both it and a fingerprint with colons.
//
// The last two terms find a certificate by the machine: the name of a deployment target
// that it was delivered to, and the name, agent or address of a listener where a check
// saw it. They read the evidence that the certificate's page shows, within the tenant
// of the statement (its parameter $1), and each runs once for the whole statement.
func certificateSearchClause(position int) string {
	return fmt.Sprintf(` AND (
   strpos(lower(subject), lower($%[1]d)) > 0 OR
   EXISTS (SELECT 1 FROM unnest(sans) AS name WHERE strpos(lower(name), lower($%[1]d)) > 0) OR
   strpos(lower(issuer), lower($%[1]d)) > 0 OR
   strpos(lower(serial), lower($%[1]d)) > 0 OR
   strpos(lower(serial), nullif(ltrim(replace(lower($%[1]d), ':', ''), '0'), '')) > 0 OR
   strpos(lower(fingerprint), nullif(replace(lower($%[1]d), ':', ''), '')) > 0 OR
   strpos(lower(status), lower($%[1]d)) > 0 OR
   strpos(lower(deployment_location), lower($%[1]d)) > 0 OR
   id::text = lower($%[1]d) OR
   fingerprint IN (SELECT r.fingerprint FROM connector_delivery_receipts r
                    WHERE r.tenant_id = $1 AND r.fingerprint <> ''
                      AND r.destination IN ('connector.deploy', 'endpoint.renew') AND r.status IN ('delivered', 'verified')
                      AND (strpos(lower(r.target), lower($%[1]d)) > 0 OR strpos(lower(r.connector), lower($%[1]d)) > 0)) OR
   fingerprint IN (SELECT ev.observed_fingerprint FROM endpoint_verifications ev
                    WHERE ev.tenant_id = $1 AND ev.reached AND ev.observed_fingerprint <> ''
                      AND (strpos(lower(ev.address), lower($%[1]d)) > 0 OR strpos(lower(ev.endpoint_id), lower($%[1]d)) > 0
                           OR strpos(lower(ev.agent_common_name), lower($%[1]d)) > 0)))`, position)
}

// CountMatchingCertificates counts the certificates that the same search, status and
// expiry window select, whatever the page size, so a page can say how many
// more exist.
func (s *Store) CountMatchingCertificates(ctx context.Context, tenantID string, expiringFrom, expiringBefore *time.Time, query string, needsActionAt *time.Time, status string, heldBy ...string) (int, error) {
	query = NormalizeCertificateQuery(query)
	if !validCertificateStatusFilter(status) {
		return 0, fmt.Errorf("certificate status filter %q is not supported", status)
	}
	clauses := ""
	args := []any{tenantID}
	if status != "" {
		clauses += " AND status = '" + status + "'"
	}
	if expiringBefore != nil {
		clauses += fmt.Sprintf(` AND status = 'active' AND not_after < $%d
		 AND %s
		 AND not_after >= COALESCE($%d::timestamptz, '-infinity'::timestamptz)`, len(args)+1, lastingSQL("certificates"), len(args)+2)
		args = append(args, *expiringBefore, expiringFrom)
	}
	if needsActionAt != nil {
		clauses += needsActionClause(len(args) + 1)
		args = append(args, *needsActionAt)
	}
	if query != "" {
		args = append(args, query)
		clauses += certificateSearchClause(len(args))
	}
	if len(heldBy) > 0 && heldBy[0] != "" {
		args = append(args, heldBy[0])
		clauses += heldByClause(len(args))
	}
	var total int
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM certificates WHERE tenant_id = $1`+clauses, args...).Scan(&total)
	})
	return total, err
}

// SearchOrderedCertificatesPage applies the same literal search and expiry
// bounds to each order. Only the legacy expiry cursor carries a timestamp. needsActionAt
// keeps, in an ordered page, the certificates that a person has to look at at that time.
func (s *Store) SearchOrderedCertificatesPage(ctx context.Context, tenantID, afterID string, afterNotAfter *time.Time, limit int, expiringFrom, expiringBefore *time.Time, query string, order CertificateOrder, needsActionAt *time.Time, status string, heldBy ...string) ([]Certificate, error) {
	return s.searchCertificates(ctx, certificateColumns, tenantID, afterID, afterNotAfter, limit, expiringFrom, expiringBefore, query, order, needsActionAt, status, heldBy...)
}

// SearchCertificateListPage is SearchOrderedCertificatesPage for an inventory answer:
// the records come without the PEM text where they hold the DER.
func (s *Store) SearchCertificateListPage(ctx context.Context, tenantID, afterID string, afterNotAfter *time.Time, limit int, expiringFrom, expiringBefore *time.Time, query string, order CertificateOrder, needsActionAt *time.Time, status string, heldBy ...string) ([]Certificate, error) {
	return s.searchCertificates(ctx, certificateListColumns, tenantID, afterID, afterNotAfter, limit, expiringFrom, expiringBefore, query, order, needsActionAt, status, heldBy...)
}

func (s *Store) searchCertificates(ctx context.Context, columns, tenantID, afterID string, afterNotAfter *time.Time, limit int, expiringFrom, expiringBefore *time.Time, query string, order CertificateOrder, needsActionAt *time.Time, status string, heldBy ...string) ([]Certificate, error) {
	query = NormalizeCertificateQuery(query)
	if !validCertificateStatusFilter(status) {
		return nil, fmt.Errorf("certificate status filter %q is not supported", status)
	}
	// The status is one of a fixed set checked above, never operator text.
	statusClause := ""
	if status != "" {
		statusClause = " AND status = '" + status + "'"
	}
	held := ""
	if len(heldBy) > 0 {
		held = heldBy[0]
	}
	if held != "" {
		// The clause is written when the position of its parameter is known.
		statusClause += "{held}"
	}
	searchClause := func(position int) string {
		if query == "" {
			return ""
		}
		return certificateSearchClause(position)
	}
	searchArgs := func(args ...any) []any {
		if query != "" {
			return append(args, query)
		}
		return args
	}
	var sql string
	var args []any
	switch {
	case order != "":
		seek, by, err := order.pageSQL(afterID == ZeroUUID)
		if err != nil {
			return nil, err
		}
		args = []any{tenantID, afterID, limit}
		bounds := ""
		if expiringBefore != nil {
			bounds = ` AND status = 'active' AND not_after < $4
             AND ` + lastingSQL("certificates") + `
             AND not_after >= COALESCE($5::timestamptz, '-infinity'::timestamptz)`
			args = append(args, *expiringBefore, expiringFrom)
		}
		if needsActionAt != nil {
			bounds += needsActionClause(len(args) + 1)
			args = append(args, *needsActionAt)
		}
		sql = `SELECT ` + columns + `
     FROM certificates WHERE tenant_id = $1 AND ` + seek + bounds + statusClause + searchClause(len(args)+1) + `
     ORDER BY ` + by + ` LIMIT $3`
	case expiringBefore != nil && afterNotAfter != nil:
		// Expiry-ordered keyset (subsequent pages): walk (not_after, id) in order so
		// the composite expiry index (tenant_id, not_after, id) serves both the
		// filter and the ordering. The row-value comparison (not_after, id) >
		// (afterNotAfter, afterID) is the keyset. not_after is nullable, but a NULL
		// never satisfies "< expiringBefore", so only non-NULL rows are returned and
		// the comparison is well-defined.
		sql = `SELECT ` + columns + `
				   FROM certificates
				  WHERE tenant_id = $1 AND status = 'active' AND not_after < $2
				    AND ` + lastingSQL("certificates") + `
				    AND not_after >= COALESCE($6::timestamptz, '-infinity'::timestamptz)
				    AND (not_after, id) > ($3, $4)` + statusClause + searchClause(7) + `
				  ORDER BY not_after, certificates.id LIMIT $5`
		args = []any{tenantID, *expiringBefore, *afterNotAfter, afterID, limit, expiringFrom}
	case expiringBefore != nil:
		// Expiry-ordered first page: no keyset lower bound yet, just the filter,
		// ordered by (not_after, id) so it rides the same composite index.
		sql = `SELECT ` + columns + `
				   FROM certificates
				  WHERE tenant_id = $1 AND status = 'active' AND not_after < $2
				    AND ` + lastingSQL("certificates") + `
				    AND not_after >= COALESCE($4::timestamptz, '-infinity'::timestamptz)` + statusClause + searchClause(5) + `
				  ORDER BY not_after, certificates.id LIMIT $3`
		args = []any{tenantID, *expiringBefore, limit, expiringFrom}
	default:
		// Plain page: keyset on id alone, riding the primary key.
		sql = `SELECT ` + columns + `
				   FROM certificates
				  WHERE tenant_id = $1 AND id > $2` + statusClause + searchClause(4) + `
				  ORDER BY certificates.id LIMIT $3`
		args = []any{tenantID, afterID, limit}
	}
	args = searchArgs(args...)
	if held != "" {
		args = append(args, held)
		sql = strings.Replace(sql, "{held}", heldByClause(len(args)), 1)
	}
	var out []Certificate
	err := s.tenantReads(ctx, tenantID, readStep{TenantRead{sql: sql, args: args}, func(rows pgx.Rows) error {
		for rows.Next() {
			var c Certificate
			if err := scanCertificate(rows, &c); err != nil {
				return err
			}
			out = append(out, c)
		}
		return rows.Err()
	}})
	return out, err
}

// CurrentCertificateForIdentityExistsTx reports whether the tenant already
// holds a current certificate (active and unexpired) with exactly this subject
// and this set of subject alternative names. A new certificate for such an
// identity is a renewal of it, not an addition to what the tenant holds.
func (s *Store) CurrentCertificateForIdentityExistsTx(ctx context.Context, tx pgx.Tx, tenantID, subject string, sans []string, at time.Time) (bool, error) {
	if subject == "" && len(sans) == 0 {
		return false, nil
	}
	if sans == nil {
		sans = []string{}
	}
	var exists bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM certificates
		  WHERE tenant_id = $1 AND status = 'active' AND (not_after IS NULL OR not_after > $2)
		    AND subject = $3 AND sans @> $4::text[] AND sans <@ $4::text[])`,
		tenantID, at, subject, sans).Scan(&exists)
	return exists, err
}

// CountCurrentCertificatesTx counts a tenant's current certificates at at
// (MTR-D1): active ones that have not expired. A renewal leaves its
// predecessor superseded and a revocation leaves it revoked, so neither
// counts, and neither does a certificate past its notAfter.
func CountCurrentCertificatesTx(ctx context.Context, tx pgx.Tx, tenantID string, at time.Time) (int64, error) {
	var n int64
	err := tx.QueryRow(ctx, `SELECT count(*) FROM certificates
		  WHERE tenant_id = $1 AND status = 'active' AND (not_after IS NULL OR not_after > $2)`, tenantID, at).Scan(&n)
	return n, err
}

// IssuedByTrstctl reports whether trstctl issued the certificate, as opposed to finding it: a
// lifecycle issuance has an event of its own, and an enrollment protocol keeps the key of the
// request that asked for it.
func (c Certificate) IssuedByTrstctl() bool {
	return c.IssuanceEventID != "" || (c.EnrollmentProtocol != "" && strings.HasPrefix(c.IssuanceIdempotencyKey, "protocol-issue:"))
}
