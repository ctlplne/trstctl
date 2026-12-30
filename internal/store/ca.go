// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/events"
)

// This file holds the private-CA hierarchy repositories (F48, S4.15): the CA
// authorities trstctl operates and the m-of-n key ceremonies that gate CA-key
// creation. Every query is tenant-scoped and runs under row-level security
// (AN-1). The CA's signing key is never stored here — only its certificate
// (public material); key custody is the signer/HSM (AN-4).

// CAAuthority is a root or intermediate CA trstctl operates, with its policy.
type CAAuthority struct {
	ID                string
	TenantID          string
	ParentID          *string
	CommonName        string
	Kind              string // root | intermediate
	Status            string // active | superseded | revoked
	CertificatePEM    string
	SignerHandle      string
	Serial            string
	NotAfter          *time.Time
	MaxPathLen        int
	PermittedDNSNames []string
	EKUs              []string
	ReplacesID        *string
	CreatedAt         time.Time
	// RevokedAt and RevocationReason are set when the authority's key was
	// administratively revoked (status 'revoked').
	RevokedAt        *time.Time
	RevocationReason string
}

// InsertCAAuthority inserts a CA authority with a server-generated id, returning
// it populated with that id and created_at.
func (s *Store) InsertCAAuthority(ctx context.Context, c CAAuthority) (CAAuthority, error) {
	var out CAAuthority
	err := s.WithTenant(ctx, c.TenantID, func(tx pgx.Tx) error {
		var err error
		out, err = s.InsertCAAuthorityTx(ctx, tx, c)
		return err
	})
	return out, err
}

// InsertCAAuthorityTx inserts a CA authority on the caller's transaction (so a
// rotation can insert the successor and supersede the predecessor atomically).
func (s *Store) InsertCAAuthorityTx(ctx context.Context, tx pgx.Tx, c CAAuthority) (CAAuthority, error) {
	dns := c.PermittedDNSNames
	if dns == nil {
		dns = []string{}
	}
	ekus := c.EKUs
	if ekus == nil {
		ekus = []string{}
	}
	status := c.Status
	if status == "" {
		status = "active"
	}
	err := tx.QueryRow(ctx,
		`INSERT INTO ca_authorities
		        (id, tenant_id, parent_id, common_name, kind, status, certificate_pem,
		         signer_handle, serial, not_after, max_path_len, permitted_dns_names, ekus, replaces_id)
		 VALUES (gen_random_uuid(), $1, $2, $3, $4, $5, $6, $7, NULLIF($8, ''), $9, $10, $11, $12, $13)
		 RETURNING id::text, created_at`,
		c.TenantID, c.ParentID, c.CommonName, c.Kind, status, c.CertificatePEM,
		c.SignerHandle, c.Serial, c.NotAfter, c.MaxPathLen, dns, ekus, c.ReplacesID).
		Scan(&c.ID, &c.CreatedAt)
	c.Status = status
	c.PermittedDNSNames = dns
	c.EKUs = ekus
	return c, err
}

func scanCAAuthority(row pgx.Row, c *CAAuthority) error {
	return row.Scan(&c.ID, &c.TenantID, &c.ParentID, &c.CommonName, &c.Kind, &c.Status,
		&c.CertificatePEM, &c.SignerHandle, &c.Serial, &c.NotAfter, &c.MaxPathLen, &c.PermittedDNSNames, &c.EKUs,
		&c.ReplacesID, &c.CreatedAt, &c.RevokedAt, &c.RevocationReason)
}

// GetCAAuthority loads a CA authority in its tenant context.
func (s *Store) GetCAAuthority(ctx context.Context, tenantID, id string) (CAAuthority, error) {
	var c CAAuthority
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return scanCAAuthority(tx.QueryRow(ctx,
			`SELECT id::text, tenant_id::text, parent_id::text, common_name, kind, status,
			        certificate_pem, COALESCE(signer_handle, ''), serial, not_after, max_path_len, permitted_dns_names, ekus, replaces_id::text, created_at,
			        revoked_at, COALESCE(revocation_reason, '')
			   FROM ca_authorities WHERE tenant_id = $1 AND id = $2`, tenantID, id), &c)
	})
	return c, err
}

// GetCAAuthorityBySignerHandle binds a public signer handle to one tenant's
// managed CA. The tenant/handle lookup uses the unique partial index created
// with signer-backed authorities; issuer registration must not search all CAs.
func (s *Store) GetCAAuthorityBySignerHandle(ctx context.Context, tenantID, handle string) (CAAuthority, error) {
	var c CAAuthority
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return scanCAAuthority(tx.QueryRow(ctx,
			`SELECT id::text, tenant_id::text, parent_id::text, common_name, kind, status,
			        certificate_pem, COALESCE(signer_handle, ''), serial, not_after, max_path_len,
			        permitted_dns_names, ekus, replaces_id::text, created_at,
			        revoked_at, COALESCE(revocation_reason, '')
			   FROM ca_authorities
			  WHERE tenant_id = $1 AND signer_handle = $2`, tenantID, handle), &c)
	})
	return c, err
}

// CAAuthorityCertificateTx returns only the public certificate needed to
// verify a managed leaf event against its claimed issuing authority. It uses
// the caller's tenant transaction and does not lock the authority row, keeping
// the certificate metadata projection's lock order stable during replay.
func (s *Store) CAAuthorityCertificateTx(ctx context.Context, tx pgx.Tx, tenantID, id string) ([]byte, error) {
	var certificate string
	err := tx.QueryRow(ctx, `SELECT certificate_pem FROM ca_authorities
		WHERE tenant_id = $1 AND id = $2`, tenantID, id).Scan(&certificate)
	return []byte(certificate), err
}

// GetCAAuthorityForUpdateTx loads and row-locks a CA authority in the caller's
// tenant transaction. Rotation uses this to make the predecessor/successor state
// transition one atomic decision under PostgreSQL RLS.
func (s *Store) GetCAAuthorityForUpdateTx(ctx context.Context, tx pgx.Tx, tenantID, id string) (CAAuthority, error) {
	var c CAAuthority
	err := scanCAAuthority(tx.QueryRow(ctx,
		`SELECT id::text, tenant_id::text, parent_id::text, common_name, kind, status,
		        certificate_pem, COALESCE(signer_handle, ''), serial, not_after, max_path_len, permitted_dns_names, ekus, replaces_id::text, created_at,
			        revoked_at, COALESCE(revocation_reason, '')
		   FROM ca_authorities WHERE tenant_id = $1 AND id = $2 FOR UPDATE`, tenantID, id), &c)
	return c, err
}

// ListCAAuthorities returns a tenant's CA authorities, oldest first.
func (s *Store) ListCAAuthorities(ctx context.Context, tenantID string) ([]CAAuthority, error) {
	var out []CAAuthority
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`SELECT id::text, tenant_id::text, parent_id::text, common_name, kind, status,
			        certificate_pem, COALESCE(signer_handle, ''), serial, not_after, max_path_len, permitted_dns_names, ekus, replaces_id::text, created_at,
			        revoked_at, COALESCE(revocation_reason, '')
			   FROM ca_authorities WHERE tenant_id = $1 ORDER BY created_at, id`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var c CAAuthority
			if err := scanCAAuthority(rows, &c); err != nil {
				return err
			}
			out = append(out, c)
		}
		return rows.Err()
	})
	return out, err
}

// ManagedCAAuthoritiesWithIssuedCerts returns only signer-backed authorities
// with a serial ledger in this tenant. A superseded authority remains included:
// its predecessor CRL must stay fresh until its issued leaves are no longer
// relied upon. A revoked authority is excluded: its key signs nothing, so its
// CRL cannot be refreshed, and its own certificate's revocation covers its
// leaves. Both joined tables carry the tenant predicate under RLS.
func (s *Store) ManagedCAAuthoritiesWithIssuedCerts(ctx context.Context, tenantID string) ([]string, error) {
	return s.managedCAAuthorities(ctx, tenantID, false)
}

// ManagedCAAuthoritiesForStatus includes parents that have signed only
// intermediates. The issuance ledger records a child's revocation, but its
// original issuance lives in ca_authorities. Keep the leaf ledger unchanged.
func (s *Store) ManagedCAAuthoritiesForStatus(ctx context.Context, tenantID string) ([]string, error) {
	return s.managedCAAuthorities(ctx, tenantID, true)
}

func (s *Store) managedCAAuthorities(ctx context.Context, tenantID string, includeChildren bool) ([]string, error) {
	var ids []string
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT authority.id::text
            FROM ca_authorities AS authority
            WHERE authority.tenant_id = $1
              AND NULLIF(authority.signer_handle, '') IS NOT NULL
              AND authority.status <> 'revoked'
              AND (EXISTS (SELECT 1 FROM ca_issued_certs AS issued
                           WHERE issued.tenant_id = $1 AND issued.ca_id = authority.id)
                   OR ($2 AND EXISTS (SELECT 1 FROM ca_authorities AS child
                       WHERE child.tenant_id = $1 AND child.parent_id = authority.id
                         AND child.kind = 'intermediate' AND child.status IN ('active','superseded'))))
            ORDER BY 1`, tenantID, includeChildren)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				return err
			}
			ids = append(ids, id)
		}
		return rows.Err()
	})
	return ids, err
}

// FindActiveCAAuthoritySuccessor returns the active signer-backed replacement for
// a superseded authority. This is what lets the old issuance URL keep working
// during a zero-downtime rotation window while the actual signer moves forward.
func (s *Store) FindActiveCAAuthoritySuccessor(ctx context.Context, tenantID, replacesID string) (CAAuthority, error) {
	var c CAAuthority
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return scanCAAuthority(tx.QueryRow(ctx,
			`SELECT id::text, tenant_id::text, parent_id::text, common_name, kind, status,
			        certificate_pem, COALESCE(signer_handle, ''), serial, not_after, max_path_len, permitted_dns_names, ekus, replaces_id::text, created_at,
			        revoked_at, COALESCE(revocation_reason, '')
			   FROM ca_authorities
			  WHERE tenant_id = $1 AND replaces_id = $2 AND status = 'active'
			  ORDER BY created_at DESC, id DESC
			  LIMIT 1`,
			tenantID, replacesID), &c)
	})
	return c, err
}

// SupersedeCAAuthorityTx marks a CA authority superseded, on the caller's
// transaction (so it commits atomically with inserting its successor).
func (s *Store) SupersedeCAAuthorityTx(ctx context.Context, tx pgx.Tx, tenantID, id string) error {
	tag, err := tx.Exec(ctx,
		`UPDATE ca_authorities SET status = 'superseded' WHERE tenant_id = $1 AND id = $2`,
		tenantID, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return pgx.ErrNoRows
	}
	return nil
}

// ApplyCAAuthorityRotatedTx projects a ca.authority.rotated event into the CA
// hierarchy read model. Command handlers append the event; only the projector
// calls this writer, so a rebuild from the event log reproduces the same
// predecessor/successor state (AN-2).
func (s *Store) ApplyCAAuthorityRotatedTx(ctx context.Context, tx pgx.Tx, tenantID, predecessorID, successorID string) error {
	tag, err := tx.Exec(ctx,
		`UPDATE ca_authorities
		    SET status = 'superseded'
		  WHERE tenant_id = $1 AND id = $2`,
		tenantID, predecessorID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return pgx.ErrNoRows
	}
	tag, err = tx.Exec(ctx,
		`UPDATE ca_authorities
		    SET replaces_id = $2
		  WHERE tenant_id = $1 AND id = $3`,
		tenantID, predecessorID, successorID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return pgx.ErrNoRows
	}
	return nil
}

// ApplyCAAuthorityRevokedTx projects ca.authority.revoked: the authority stops
// issuing (every issue path requires status 'active') and records when the
// signer revoked its key and why. A replay keeps the first revocation.
func (s *Store) ApplyCAAuthorityRevokedTx(ctx context.Context, tx pgx.Tx, tenantID, authorityID, reason string, revokedAt time.Time) error {
	tag, err := tx.Exec(ctx,
		`UPDATE ca_authorities
		    SET status = 'revoked',
		        revoked_at = COALESCE(revoked_at, $3),
		        revocation_reason = COALESCE(revocation_reason, $4)
		  WHERE tenant_id = $1 AND id = $2`,
		tenantID, authorityID, revokedAt.UTC(), reason)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return pgx.ErrNoRows
	}
	return cancelIssuerPublicationsTx(ctx, tx, tenantID, authorityID)
}

// ApplyCAAuthorityCreatedTx projects a replayable CA-authority creation/import
// event. The event owns the authority id, certificate metadata, signer handle, and
// ceremony id, so rebuilding from the log reproduces both the ca_authorities row
// and the consumed ceremony state in one projection transaction (AN-2).
func (s *Store) ApplyCAAuthorityCreatedTx(ctx context.Context, tx pgx.Tx, authority CAAuthority, ceremonyID string, completedAt time.Time) error {
	if authority.ID == "" {
		return errors.New("store: projected CA authority id is required")
	}
	if authority.CreatedAt.IsZero() {
		authority.CreatedAt = completedAt
	}
	if authority.CreatedAt.IsZero() {
		authority.CreatedAt = time.Now().UTC()
	}
	if ceremonyID != "" {
		if completedAt.IsZero() {
			completedAt = authority.CreatedAt
		}
		// The command holds this ceremony row before it appends the event.
		// The durable tail can project that event while the command is still
		// projecting it inline. Taking the authority upsert lock first here
		// forms an ABBA cycle with the command's ceremony-then-authority order.
		tag, err := tx.Exec(ctx,
			`UPDATE ca_key_ceremonies
			    SET status = 'completed', completed_at = $3
			  WHERE tenant_id = $1 AND id = $2 AND status IN ('pending', 'completed')`,
			authority.TenantID, ceremonyID, completedAt)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrKeyCeremonyNotPending
		}
	}
	return applyCAAuthorityUpsertTx(ctx, tx, authority)
}

// ApplyCAAuthorityRekeyedTx projects a ca.authority.rekeyed event into the CA
// hierarchy read model. The event owns the successor id and public certificate
// bytes, so replay never invents a different CA row for the same re-key ceremony.
func (s *Store) ApplyCAAuthorityRekeyedTx(ctx context.Context, tx pgx.Tx, successor CAAuthority, predecessorID, ceremonyID string) error {
	if successor.CreatedAt.IsZero() {
		successor.CreatedAt = time.Now().UTC()
	}
	if successor.ReplacesID == nil {
		replacesID := predecessorID
		successor.ReplacesID = &replacesID
	}
	tag, err := tx.Exec(ctx,
		`UPDATE ca_authorities
		    SET status = 'superseded'
		  WHERE tenant_id = $1 AND id = $2`,
		successor.TenantID, predecessorID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return pgx.ErrNoRows
	}
	if err := applyCAAuthorityUpsertTx(ctx, tx, successor); err != nil {
		return err
	}
	if ceremonyID != "" {
		return s.ApplyKeyCeremonyCompletedTx(ctx, tx, successor.TenantID, ceremonyID, successor.CreatedAt)
	}
	return nil
}

func applyCAAuthorityUpsertTx(ctx context.Context, tx pgx.Tx, authority CAAuthority) error {
	dns := authority.PermittedDNSNames
	if dns == nil {
		dns = []string{}
	}
	ekus := authority.EKUs
	if ekus == nil {
		ekus = []string{}
	}
	status := authority.Status
	if status == "" {
		status = "active"
	}
	if err := lockUpsertArbiterTx(ctx, tx, "ca_authorities", authority.TenantID, authority.ID); err != nil {
		return err
	}
	tag, err := tx.Exec(ctx,
		`INSERT INTO ca_authorities
		        (id, tenant_id, parent_id, common_name, kind, status, certificate_pem,
		         signer_handle, serial, not_after, max_path_len, permitted_dns_names, ekus, replaces_id, created_at)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NULLIF($9, ''), $10, $11, $12, $13, $14, $15)
		 ON CONFLICT (id) DO UPDATE
		    SET parent_id = EXCLUDED.parent_id,
		        common_name = EXCLUDED.common_name,
		        kind = EXCLUDED.kind,
		        status = EXCLUDED.status,
		        certificate_pem = EXCLUDED.certificate_pem,
		        signer_handle = EXCLUDED.signer_handle,
		        serial = EXCLUDED.serial,
		        not_after = EXCLUDED.not_after,
		        max_path_len = EXCLUDED.max_path_len,
		        permitted_dns_names = EXCLUDED.permitted_dns_names,
		        ekus = EXCLUDED.ekus,
			        replaces_id = EXCLUDED.replaces_id,
			        created_at = EXCLUDED.created_at
			  WHERE ca_authorities.tenant_id = EXCLUDED.tenant_id`,
		authority.ID, authority.TenantID, authority.ParentID, authority.CommonName, authority.Kind, status,
		authority.CertificatePEM, authority.SignerHandle, authority.Serial, authority.NotAfter, authority.MaxPathLen,
		dns, ekus, authority.ReplacesID, authority.CreatedAt)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return pgx.ErrNoRows
	}
	return nil
}

// KeyCeremony is an m-of-n CA key-generation ceremony. Approvals measures
// quorum credit. RecordedApprovals counts distinct custodian records backed
// by approval events, including any explicit single-operator exception.
// Opener is the authenticated principal who started it (empty when
// unattributed), used to enforce opener != approver separation of duties
// (PKIGOV-006).
type KeyCeremony struct {
	ID                string
	TenantID          string
	Purpose           string
	Threshold         int
	Status            string // pending | completed | cancelled
	Approvals         int
	RecordedApprovals int
	SoleOperator      bool
	Opener            string
	CreatedAt         time.Time
	ClosedAt          *time.Time
	ClosedBy          string
	CloseReason       string
	// Reviewed is the CA settings that the custodians reviewed, as JSON text, or empty.
	Reviewed string
}

// KeyCeremonyApprovalEvidence is one distinct custodian approval that is bound
// to an immutable ca.ceremony.approved event. Rows without both event id and
// sequence are deliberately absent from this view and have no quorum power.
type KeyCeremonyApprovalEvidence struct {
	Custodian     string
	EventID       string
	EventSequence uint64
	ApprovedAt    time.Time
	// SoleOperator marks the opener's own approval under single-operator
	// standing. One such approval stands for the ceremony's whole threshold.
	SoleOperator bool
}

// ErrSelfApproval is returned when a ceremony's opener attempts to approve their
// own ceremony, violating opener != approver separation of duties (PKIGOV-006).
var ErrSelfApproval = errors.New("store: ceremony opener may not approve their own ceremony (separation of duties)")

// ErrAnonymousApproval is returned when a ceremony approval carries no custodian
// identity (PKIGOV-006): a custodian must be a named, authenticated principal, not
// an empty string.
var ErrAnonymousApproval = errors.New("store: ceremony approval requires an authenticated custodian identity")

// ErrKeyCeremonyNotPending is returned when a CA operation tries to consume a
// completed ceremony. Ceremonies are single-use approvals.
var ErrKeyCeremonyNotPending = errors.New("store: key ceremony is not pending")

// ErrKeyCeremonyPurposeMismatch is returned when a CA operation tries to consume
// a ceremony opened for a different operation/resource.
var ErrKeyCeremonyPurposeMismatch = errors.New("store: key ceremony purpose mismatch")

// ErrKeyCeremonyQuorumNotMet is returned when a CA operation tries to consume a
// ceremony before its approval threshold is reached.
var ErrKeyCeremonyQuorumNotMet = errors.New("the key ceremony does not have its approvals yet: give them under Certificate authorities, tab Lifecycle, at the bottom of the page")

// KeyCeremonyQuorumError says how far a ceremony is from its threshold, so the person who
// tried to use it learns how many approvals are missing and where they are given.
type KeyCeremonyQuorumError struct{ Approvals, Threshold int }

func (e *KeyCeremonyQuorumError) Error() string {
	missing := "1 more is needed"
	if n := e.Threshold - e.Approvals; n != 1 {
		missing = fmt.Sprintf("%d more are needed", n)
	}
	return fmt.Sprintf("this key ceremony is short of its quorum with %d of %d approvals, so %s: give them under Certificate authorities, tab Lifecycle, at the bottom of the page, then try again",
		e.Approvals, e.Threshold, missing)
}

// Is lets callers keep matching ErrKeyCeremonyQuorumNotMet.
func (e *KeyCeremonyQuorumError) Is(target error) bool { return target == ErrKeyCeremonyQuorumNotMet }

var (
	// ErrCeremonySoleOperatorUnavailable refuses an opener's approval of their
	// own ceremony when single-operator mode is off or another person
	// can decide CA ceremonies.
	ErrCeremonySoleOperatorUnavailable = errors.New("store: single-operator approval is not available for this tenant")
	// ErrCeremonySoleOperatorNotOpener refuses a single-operator approval from
	// anyone but the ceremony's opener.
	ErrCeremonySoleOperatorNotOpener = errors.New("store: a single-operator approval is the ceremony opener's own")
)

// CreateKeyCeremony starts a ceremony requiring threshold approvals, recording the
// opener (the authenticated principal starting it, for opener != approver SoD),
// and returns its id.
func (s *Store) CreateKeyCeremony(ctx context.Context, tenantID, purpose, opener string, threshold int) (string, error) {
	var id string
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx,
			`INSERT INTO ca_key_ceremonies (id, tenant_id, purpose, opener, threshold)
			 VALUES (gen_random_uuid(), $1, $2, $3, $4)
			 RETURNING id::text`,
			tenantID, purpose, opener, threshold).Scan(&id)
	})
	return id, err
}

// ApplyKeyCeremonyStartedTx projects a ca.ceremony.started event into the
// ceremony read model. The event carries the stable ceremony id; created_at comes
// from the event envelope so replay reproduces live state.
func (s *Store) ApplyKeyCeremonyStartedTx(ctx context.Context, tx pgx.Tx, c KeyCeremony) error {
	if c.CreatedAt.IsZero() {
		c.CreatedAt = time.Now().UTC()
	}
	status := c.Status
	if status == "" {
		status = "pending"
	}
	_, err := tx.Exec(ctx,
		`INSERT INTO ca_key_ceremonies (id, tenant_id, purpose, opener, threshold, status, created_at, reviewed)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		 ON CONFLICT (id) DO NOTHING`,
		c.ID, c.TenantID, c.Purpose, c.Opener, c.Threshold, status, c.CreatedAt, c.Reviewed)
	return err
}

// KeyCeremonyApprovalEvidenced reports whether custodian already has immutable
// event evidence for this ceremony. It is a read-side idempotency check for the
// command layer; approval rows without evidence do not count toward quorum.
func (s *Store) KeyCeremonyApprovalEvidenced(ctx context.Context, tenantID, ceremonyID, custodian string) (bool, error) {
	var ok bool
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx,
			`SELECT EXISTS (
				SELECT 1 FROM ca_ceremony_approvals
				 WHERE tenant_id = $1 AND ceremony_id = $2 AND custodian = $3
				   AND approval_event_id IS NOT NULL
			)`,
			tenantID, ceremonyID, custodian).Scan(&ok)
	})
	return ok, err
}

// ApplyKeyCeremonyApprovedTx projects a ca.ceremony.approved event into the
// evidence-backed approval read model. The event envelope supplies the immutable
// event id and sequence; without those, the approval cannot count toward quorum.
func (s *Store) ApplyKeyCeremonyApprovedTx(ctx context.Context, tx pgx.Tx, tenantID, ceremonyID, custodian, eventID string, eventSequence uint64, approvedAt time.Time) error {
	return s.ApplyKeyCeremonyApprovalTx(ctx, tx, tenantID, ceremonyID, custodian, eventID, eventSequence, approvedAt, false)
}

// CACalendarOpener opens the re-key ceremonies the CA calendar drafts. It is
// not a person, so in single-operator mode the tenant's only operator may
// approve such a ceremony alone, as if they had opened it.
const CACalendarOpener = "trstctl:ca-calendar"

// SoleOperatorCeremonyApprovalAllowedTx is the live check for an opener's own
// approval: the ceremony must be custodian's own (see OwnRequestTx) or drafted by the
// calendar, and custodian must hold single-operator standing. The caller holds the
// ceremony row lock.
func (s *Store) SoleOperatorCeremonyApprovalAllowedTx(ctx context.Context, tx pgx.Tx, tenantID, opener, custodian string) error {
	own := opener == CACalendarOpener
	if opener != "" && !own {
		var err error
		if own, err = s.OwnRequestTx(ctx, tx, tenantID, opener, custodian); err != nil {
			return err
		}
	}
	if !own {
		return ErrCeremonySoleOperatorNotOpener
	}
	standing, err := s.SingleOperatorStandingTx(ctx, tx, tenantID, custodian, authz.ApprovalCACeremonies)
	if err != nil {
		return err
	}
	if !standing {
		return ErrCeremonySoleOperatorUnavailable
	}
	return nil
}

// ApplyKeyCeremonyApprovalTx is ApplyKeyCeremonyApprovedTx with the recorded
// single-operator mark. A recorded mark is trusted on replay (the member list
// may have changed since) but must still be the opener's own approval.
func (s *Store) ApplyKeyCeremonyApprovalTx(ctx context.Context, tx pgx.Tx, tenantID, ceremonyID, custodian, eventID string, eventSequence uint64, approvedAt time.Time, soleOperator bool) error {
	if custodian == "" {
		return ErrAnonymousApproval
	}
	if eventID == "" || eventSequence == 0 {
		return errors.New("store: ceremony approval evidence requires event id and sequence")
	}
	if approvedAt.IsZero() {
		approvedAt = time.Now().UTC()
	}
	var opener, status string
	if err := tx.QueryRow(ctx,
		`SELECT opener, status FROM ca_key_ceremonies
		  WHERE tenant_id = $1 AND id = $2
		  FOR UPDATE`,
		tenantID, ceremonyID).Scan(&opener, &status); err != nil {
		return err
	}
	if status != "pending" {
		var existingEventID string
		var existingSequence int64
		err := tx.QueryRow(ctx,
			`SELECT approval_event_id, approval_event_sequence
			   FROM ca_ceremony_approvals
			  WHERE tenant_id = $1 AND ceremony_id = $2 AND custodian = $3
			    AND approval_event_id IS NOT NULL
			    AND approval_event_sequence IS NOT NULL`,
			tenantID, ceremonyID, custodian).Scan(&existingEventID, &existingSequence)
		if err == nil && existingEventID == eventID && existingSequence >= 0 && uint64(existingSequence) == eventSequence {
			return nil
		}
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		return ErrKeyCeremonyNotPending
	}
	// Keep replay compatible with alias votes accepted before C0004. Live
	// reservation rejects them, and quorum validation excludes them.
	if soleOperator {
		// Whose ceremony it is was checked when the approval was given.
		if opener == "" {
			return ErrCeremonySoleOperatorNotOpener
		}
	} else if opener != "" && opener == custodian {
		return ErrSelfApproval
	}
	if err := lockUpsertArbiterTx(ctx, tx, "ca_ceremony_approvals", tenantID, ceremonyID, custodian); err != nil {
		return err
	}
	_, err := tx.Exec(ctx,
		`INSERT INTO ca_ceremony_approvals
		        (tenant_id, ceremony_id, custodian, approved_at, approval_event_id, approval_event_sequence, sole_operator)
		 VALUES ($1, $2, $3, $4, $5, $6, $7)
		 ON CONFLICT (tenant_id, ceremony_id, custodian) DO UPDATE
		    SET sole_operator = CASE WHEN ca_ceremony_approvals.approval_event_id IS NULL
		                             THEN EXCLUDED.sole_operator ELSE ca_ceremony_approvals.sole_operator END,
		        approval_event_id = COALESCE(ca_ceremony_approvals.approval_event_id, EXCLUDED.approval_event_id),
		        approval_event_sequence = COALESCE(ca_ceremony_approvals.approval_event_sequence, EXCLUDED.approval_event_sequence)`,
		tenantID, ceremonyID, custodian, approvedAt, eventID, int64(eventSequence), soleOperator) // #nosec G115 -- event sequence/count fits int64 by construction; the column is a Postgres bigint (CWE-190)
	return err
}

// ReserveKeyCeremonyApproval reserves a custodian's approval row (idempotent per
// custodian) and returns the current evidence-backed approval count plus whether
// this row still needs event evidence. It enforces PKIGOV-006: the custodian must
// be a named identity (not empty), and the ceremony's opener may not approve their
// own ceremony (opener != approver). PKIGOV-003: a reserved row has no quorum power
// until AttachKeyCeremonyApprovalEvidence records the event id/sequence that is
// present in the immutable audit bundle.
func (s *Store) ReserveKeyCeremonyApproval(ctx context.Context, tenantID, ceremonyID, custodian string) (int, bool, error) {
	if custodian == "" {
		return 0, false, ErrAnonymousApproval
	}
	var count int
	var evidenced bool
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		// Separation of duties: a ceremony's opener cannot also approve it.
		var opener, status string
		if err := tx.QueryRow(ctx,
			`SELECT opener, status FROM ca_key_ceremonies WHERE tenant_id = $1 AND id = $2 FOR UPDATE`,
			tenantID, ceremonyID).Scan(&opener, &status); err != nil {
			return err
		}
		if status != "pending" {
			return ErrKeyCeremonyNotPending
		}
		fenced, err := s.CACeremonyCancelCommandExistsTx(ctx, tx, tenantID, ceremonyID)
		if err != nil {
			return err
		}
		if fenced {
			return ErrKeyCeremonyNotPending
		}
		if opener != "" && authz.SameApprovalPrincipal(opener, custodian) {
			return ErrSelfApproval
		}
		minter, err := s.DelegatedTokenMinterMatchesTx(ctx, tx, tenantID, opener, []string{custodian})
		if err != nil {
			return err
		}
		if minter {
			return ErrSelfApproval
		}
		if _, err := tx.Exec(ctx,
			`INSERT INTO ca_ceremony_approvals (tenant_id, ceremony_id, custodian)
			 VALUES ($1, $2, $3)
			 ON CONFLICT DO NOTHING`,
			tenantID, ceremonyID, custodian); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx,
			`SELECT approval_event_id IS NOT NULL
			   FROM ca_ceremony_approvals
			  WHERE tenant_id = $1 AND ceremony_id = $2 AND custodian = $3`,
			tenantID, ceremonyID, custodian).Scan(&evidenced); err != nil {
			return err
		}
		summary, err := s.keyCeremonyApprovalSummaryTx(ctx, tx, tenantID, ceremonyID, opener)
		count = summary.credit
		return err
	})
	return count, !evidenced, err
}

// AttachKeyCeremonyApprovalEvidence gives a reserved approval row quorum power by
// binding it to the event id and stream sequence returned by events.Append. If the
// event append never happened, callers cannot call this method with real evidence,
// and the row remains ignored by quorum checks.
func (s *Store) AttachKeyCeremonyApprovalEvidence(ctx context.Context, tenantID, ceremonyID, custodian, eventID string, eventSequence uint64) (int, error) {
	if eventID == "" || eventSequence == 0 {
		return 0, errors.New("store: ceremony approval evidence requires event id and sequence")
	}
	var count int
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		if err := s.LockPendingKeyCeremonyTx(ctx, tx, tenantID, ceremonyID); err != nil {
			return err
		}
		var attachedID string
		if err := tx.QueryRow(ctx,
			`UPDATE ca_ceremony_approvals
			    SET approval_event_id = COALESCE(approval_event_id, $4),
			        approval_event_sequence = COALESCE(approval_event_sequence, $5)
			  WHERE tenant_id = $1 AND ceremony_id = $2 AND custodian = $3
			  RETURNING approval_event_id`,
			tenantID, ceremonyID, custodian, eventID, int64(eventSequence)).Scan(&attachedID); err != nil { // #nosec G115 -- event sequence/count fits int64 by construction; the column is a Postgres bigint (CWE-190)
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrKeyCeremonyQuorumNotMet
			}
			return err
		}
		var opener string
		if err := tx.QueryRow(ctx, `SELECT opener FROM ca_key_ceremonies WHERE tenant_id=$1 AND id=$2`, tenantID, ceremonyID).Scan(&opener); err != nil {
			return err
		}
		summary, err := s.keyCeremonyApprovalSummaryTx(ctx, tx, tenantID, ceremonyID, opener)
		count = summary.credit
		return err
	})
	return count, err
}

// GetKeyCeremony loads a ceremony with its current approval count and opener.
func (s *Store) GetKeyCeremony(ctx context.Context, tenantID, id string) (KeyCeremony, error) {
	var c KeyCeremony
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx,
			`SELECT id::text, tenant_id::text, purpose, threshold, status, opener, created_at,
			        c.closed_at, COALESCE(c.closed_by, ''), COALESCE(c.close_reason, ''), c.reviewed
			   FROM ca_key_ceremonies c WHERE tenant_id = $1 AND id = $2`, tenantID, id).
			Scan(&c.ID, &c.TenantID, &c.Purpose, &c.Threshold, &c.Status, &c.Opener, &c.CreatedAt,
				&c.ClosedAt, &c.ClosedBy, &c.CloseReason, &c.Reviewed); err != nil {
			return err
		}
		summary, err := s.keyCeremonyApprovalSummaryTx(ctx, tx, tenantID, id, c.Opener)
		c.Approvals, c.RecordedApprovals, c.SoleOperator = summary.credit, summary.recorded, summary.sole
		return err
	})
	return c, err
}

// ListKeyCeremonyIDs returns the ceremonies of a tenant with that status, or with any for an
// empty one, the newest first.
func (s *Store) ListKeyCeremonyIDs(ctx context.Context, tenantID, status string, limit int) ([]string, error) {
	var ids []string
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id::text FROM ca_key_ceremonies
			WHERE tenant_id = $1 AND ($2 = '' OR status = $2) ORDER BY created_at DESC, id LIMIT $3`, tenantID, status, limit)
		if err != nil {
			return err
		}
		ids, err = pgx.CollectRows(rows, pgx.RowTo[string])
		return err
	})
	return ids, err
}

type keyCeremonyApprovalSummary struct {
	credit   int
	recorded int
	sole     bool
}

// Keep pre-fix event-backed approvals in the audit history, but give them no
// quorum power when the custodian minted a token for the ceremony opener.
func (s *Store) keyCeremonyApprovalSummaryTx(ctx context.Context, tx pgx.Tx, tenantID, ceremonyID, opener string) (keyCeremonyApprovalSummary, error) {
	rows, err := tx.Query(ctx, `SELECT custodian, sole_operator FROM ca_ceremony_approvals
		WHERE tenant_id=$1 AND ceremony_id=$2 AND approval_event_id IS NOT NULL ORDER BY custodian LIMIT 1025`, tenantID, ceremonyID)
	if err != nil {
		return keyCeremonyApprovalSummary{}, err
	}
	custodians := make([]string, 0)
	soleSeen := false
	for rows.Next() {
		var custodian string
		var sole bool
		if err := rows.Scan(&custodian, &sole); err != nil {
			rows.Close()
			return keyCeremonyApprovalSummary{}, err
		}
		soleSeen = soleSeen || sole && opener != ""
		custodians = append(custodians, custodian)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return keyCeremonyApprovalSummary{}, err
	}
	rows.Close()
	if len(custodians) > 1024 {
		return keyCeremonyApprovalSummary{}, fmt.Errorf("store: ceremony approvals exceed review bound")
	}
	count := 0
	for _, custodian := range custodians {
		if authz.SameApprovalPrincipal(custodian, opener) {
			continue
		}
		minter, err := s.DelegatedTokenMinterMatchesTx(ctx, tx, tenantID, opener, []string{custodian})
		if err != nil {
			return keyCeremonyApprovalSummary{}, err
		}
		if !minter {
			count++
		}
	}
	if soleSeen {
		// A single-operator approval stands for the ceremony's whole threshold.
		var threshold int
		if err := tx.QueryRow(ctx, `SELECT threshold FROM ca_key_ceremonies WHERE tenant_id=$1 AND id=$2`,
			tenantID, ceremonyID).Scan(&threshold); err != nil {
			return keyCeremonyApprovalSummary{}, err
		}
		if count < threshold {
			count = threshold
		}
	}
	return keyCeremonyApprovalSummary{credit: count, recorded: len(custodians), sole: soleSeen}, nil
}

// LockPendingKeyCeremonyTx serializes a terminal decision with CA consumption
// and approval projection. A caller must hold this tenant transaction through
// event append and inline projection; the read model is never mutated here.
func (s *Store) LockPendingKeyCeremonyTx(ctx context.Context, tx pgx.Tx, tenantID, id string) error {
	var status string
	if err := tx.QueryRow(ctx,
		`SELECT status FROM ca_key_ceremonies WHERE tenant_id = $1 AND id = $2 FOR UPDATE`,
		tenantID, id).Scan(&status); err != nil {
		return err
	}
	if status != "pending" {
		return ErrKeyCeremonyNotPending
	}
	fenced, err := s.CACeremonyCancelCommandExistsTx(ctx, tx, tenantID, id)
	if err != nil {
		return err
	}
	if fenced {
		return ErrKeyCeremonyNotPending
	}
	effectClaimed, err := s.CACeremonyEffectCommandExistsTx(ctx, tx, tenantID, id)
	if err != nil {
		return err
	}
	if effectClaimed {
		return ErrKeyCeremonyNotPending
	}
	return nil
}

// ApplyKeyCeremonyCancelledTx projects one immutable terminal event. A replay
// of that exact event is idempotent; another terminal event cannot overwrite it.
func (s *Store) ApplyKeyCeremonyCancelledTx(ctx context.Context, tx pgx.Tx, tenantID, id, actor, reason string, event events.Event) error {
	eventID, closedAt := event.ID, event.Time
	if id == "" || actor == "" || reason == "" || eventID == "" {
		return errors.New("store: cancelled ceremony requires id, actor, reason and event id")
	}
	if closedAt.IsZero() {
		return errors.New("store: cancelled ceremony requires event time")
	}
	// Lock the first-writer command before the ceremony row, matching claim and
	// recovery. The whole transaction rolls back if the read-model update fails.
	if err := s.CompleteCACeremonyCancelCommandTx(ctx, tx, tenantID, id, event); err != nil {
		return err
	}
	tag, err := tx.Exec(ctx,
		`UPDATE ca_key_ceremonies
		    SET status = 'cancelled', closed_at = $3, closed_by = $4,
		        close_reason = $5, close_event_id = $6
		  WHERE tenant_id = $1 AND id = $2
		    AND (status = 'pending' OR (status = 'cancelled' AND close_event_id = $6))`,
		tenantID, id, closedAt, actor, reason, eventID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrKeyCeremonyNotPending
	}
	return nil
}

// ListKeyCeremonyApprovalEvidence returns only event-backed, tenant-scoped
// approvals for a ceremony. Command handlers use it together with the immutable
// event stream when an operation has an explicit operator roster: a caller-owned
// list of names can never substitute for authenticated approval evidence.
func (s *Store) ListKeyCeremonyApprovalEvidence(ctx context.Context, tenantID, id string) ([]KeyCeremonyApprovalEvidence, error) {
	var out []KeyCeremonyApprovalEvidence
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`SELECT custodian, approval_event_id, approval_event_sequence, approved_at, sole_operator
			   FROM ca_ceremony_approvals
			  WHERE tenant_id = $1 AND ceremony_id = $2
			    AND approval_event_id IS NOT NULL
			    AND approval_event_sequence IS NOT NULL
			  ORDER BY custodian`, tenantID, id)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var item KeyCeremonyApprovalEvidence
			var sequence int64
			if err := rows.Scan(&item.Custodian, &item.EventID, &sequence, &item.ApprovedAt, &item.SoleOperator); err != nil {
				return err
			}
			if sequence <= 0 {
				return errors.New("store: ceremony approval evidence has an invalid event sequence")
			}
			item.EventSequence = uint64(sequence)
			out = append(out, item)
		}
		return rows.Err()
	})
	return out, err
}

// CompleteKeyCeremony marks a ceremony completed once it has fulfilled its
// purpose (the CA key has been created).
func (s *Store) CompleteKeyCeremony(ctx context.Context, tenantID, id string) error {
	return s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx,
			`UPDATE ca_key_ceremonies SET status = 'completed', completed_at = now()
			   WHERE tenant_id = $1 AND id = $2 AND status = 'pending'
			     AND NOT EXISTS (SELECT 1 FROM ca_ceremony_cancel_commands f
			       WHERE f.tenant_id = ca_key_ceremonies.tenant_id AND f.ceremony_id = ca_key_ceremonies.id)`,
			tenantID, id)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrKeyCeremonyNotPending
		}
		return nil
	})
}

// ApplyKeyCeremonyCompletedTx projects a result event's ceremony consumption.
// Pending and already-completed are both accepted so replay is idempotent.
func (s *Store) ApplyKeyCeremonyCompletedTx(ctx context.Context, tx pgx.Tx, tenantID, id string, completedAt time.Time) error {
	if id == "" {
		return errors.New("store: projected ceremony id is required")
	}
	if completedAt.IsZero() {
		completedAt = time.Now().UTC()
	}
	tag, err := tx.Exec(ctx,
		`UPDATE ca_key_ceremonies
		    SET status = 'completed', completed_at = $3
		  WHERE tenant_id = $1 AND id = $2 AND status IN ('pending', 'completed')`,
		tenantID, id, completedAt)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrKeyCeremonyNotPending
	}
	return nil
}

// ConsumeKeyCeremonyTx validates and completes a key ceremony on the caller's
// transaction. This is the atomic governance primitive for CA mutations: the CA
// row write and the ceremony status change commit or roll back together, and a
// completed ceremony cannot be reused.
func (s *Store) ConsumeKeyCeremonyTx(ctx context.Context, tx pgx.Tx, tenantID, id, expectedPurpose string) (KeyCeremony, error) {
	c, _, err := s.ConsumeKeyCeremonyWithApprovalEvidenceTx(ctx, tx, tenantID, id, expectedPurpose)
	return c, err
}

// ConsumeKeyCeremonyWithApprovalEvidenceTx locks and consumes a ceremony while
// returning the exact immutable-event-backed approvals that gave it quorum. The
// evidence query runs under the same tenant transaction and row lock as the
// single-use status transition, so an online signer cannot race a separate
// approval read or accidentally bind a different set of custodians.
func (s *Store) ConsumeKeyCeremonyWithApprovalEvidenceTx(ctx context.Context, tx pgx.Tx, tenantID, id, expectedPurpose string) (KeyCeremony, []KeyCeremonyApprovalEvidence, error) {
	return s.keyCeremonyWithApprovalEvidenceTx(ctx, tx, tenantID, id, expectedPurpose, true)
}

// ValidateKeyCeremonyWithApprovalEvidenceTx locks and validates a ceremony but
// leaves completion to the event projector. Event-sourced commands use this
// form: append the immutable result event, then project that same event to
// consume the ceremony. If SQL commit fails after append, replay still converges
// the ceremony to completed instead of leaving source truth and read state split.
func (s *Store) ValidateKeyCeremonyWithApprovalEvidenceTx(ctx context.Context, tx pgx.Tx, tenantID, id, expectedPurpose string) (KeyCeremony, []KeyCeremonyApprovalEvidence, error) {
	return s.keyCeremonyWithApprovalEvidenceTx(ctx, tx, tenantID, id, expectedPurpose, false)
}

func (s *Store) keyCeremonyWithApprovalEvidenceTx(ctx context.Context, tx pgx.Tx, tenantID, id, expectedPurpose string, consume bool) (KeyCeremony, []KeyCeremonyApprovalEvidence, error) {
	var c KeyCeremony
	if err := tx.QueryRow(ctx,
		`SELECT c.id::text, c.tenant_id::text, c.purpose, c.threshold, c.status, c.opener, c.created_at,
		        (SELECT count(*) FROM ca_ceremony_approvals a
		          WHERE a.tenant_id = c.tenant_id AND a.ceremony_id = c.id
		            AND a.approval_event_id IS NOT NULL)
		   FROM ca_key_ceremonies c
		  WHERE c.tenant_id = $1 AND c.id = $2
		  FOR UPDATE`,
		tenantID, id).
		Scan(&c.ID, &c.TenantID, &c.Purpose, &c.Threshold, &c.Status, &c.Opener, &c.CreatedAt, &c.Approvals); err != nil {
		return c, nil, err
	}
	if c.Status != "pending" {
		return c, nil, ErrKeyCeremonyNotPending
	}
	fenced, err := s.CACeremonyCancelCommandExistsTx(ctx, tx, tenantID, id)
	if err != nil {
		return c, nil, err
	}
	if fenced {
		return c, nil, ErrKeyCeremonyNotPending
	}
	effectClaimed, err := s.CACeremonyEffectCommandExistsTx(ctx, tx, tenantID, id)
	if err != nil {
		return c, nil, err
	}
	if effectClaimed {
		return c, nil, ErrKeyCeremonyNotPending
	}
	if c.Purpose != expectedPurpose {
		return c, nil, ErrKeyCeremonyPurposeMismatch
	}
	rawApprovalCount := c.Approvals
	rows, err := tx.Query(ctx,
		`SELECT custodian, approval_event_id, approval_event_sequence, approved_at, sole_operator
		   FROM ca_ceremony_approvals
		  WHERE tenant_id = $1 AND ceremony_id = $2
		    AND approval_event_id IS NOT NULL
		    AND approval_event_sequence IS NOT NULL
		  ORDER BY custodian`, tenantID, id)
	if err != nil {
		return c, nil, err
	}
	var evidence []KeyCeremonyApprovalEvidence
	for rows.Next() {
		var item KeyCeremonyApprovalEvidence
		var sequence int64
		if err := rows.Scan(&item.Custodian, &item.EventID, &sequence, &item.ApprovedAt, &item.SoleOperator); err != nil {
			rows.Close()
			return c, nil, err
		}
		if sequence <= 0 {
			rows.Close()
			return c, nil, errors.New("store: ceremony approval evidence has an invalid event sequence")
		}
		item.EventSequence = uint64(sequence)
		evidence = append(evidence, item)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return c, nil, err
	}
	rows.Close()
	if len(evidence) != rawApprovalCount {
		return c, nil, errors.New("store: ceremony approval evidence count changed while locked")
	}
	valid := evidence[:0]
	soleStands := false
	for _, item := range evidence {
		if item.SoleOperator && c.Opener != "" {
			// The recorded single-operator approval of the opener (or of the only
			// operator, for a ceremony that a token of theirs or the calendar opened): kept as evidence
			// and standing for the whole threshold. The recorded flag is trusted;
			// the live standing is not re-read.
			soleStands = true
			valid = append(valid, item)
			continue
		}
		if authz.SameApprovalPrincipal(item.Custodian, c.Opener) {
			continue
		}
		minter, err := s.DelegatedTokenMinterMatchesTx(ctx, tx, tenantID, c.Opener, []string{item.Custodian})
		if err != nil {
			return c, nil, err
		}
		if !minter {
			valid = append(valid, item)
		}
	}
	evidence = valid
	c.Approvals = len(evidence)
	if soleStands && c.Approvals < c.Threshold {
		c.Approvals = c.Threshold
	}
	if c.Approvals < c.Threshold {
		return c, nil, &KeyCeremonyQuorumError{Approvals: c.Approvals, Threshold: c.Threshold}
	}
	if !consume {
		return c, evidence, nil
	}
	tag, err := tx.Exec(ctx,
		`UPDATE ca_key_ceremonies
		    SET status = 'completed', completed_at = now()
		  WHERE tenant_id = $1 AND id = $2 AND status = 'pending'`,
		tenantID, id)
	if err != nil {
		return c, nil, err
	}
	if tag.RowsAffected() != 1 {
		return c, nil, ErrKeyCeremonyNotPending
	}
	c.Status = "completed"
	return c, evidence, nil
}

// KeyCeremonyEvidenceMeetsThreshold reports whether validated approval evidence
// satisfies a ceremony's threshold: enough distinct custodians, or one
// single-operator approval standing for all of them.
func KeyCeremonyEvidenceMeetsThreshold(threshold int, evidence []KeyCeremonyApprovalEvidence) bool {
	for _, item := range evidence {
		if item.SoleOperator {
			return len(evidence) > 0
		}
	}
	return len(evidence) >= threshold
}

// LatestMatchingRootCeremony finds the operator's most recent ceremony with
// exactly this reviewed root specification and threshold. A cancellation still
// identifies the predecessor for a deliberately started replacement ceremony.
func (s *Store) LatestMatchingRootCeremony(ctx context.Context, tenantID, opener, purpose string, threshold int) (string, error) {
	var id string
	err := s.tenantQueryRow(ctx, tenantID, `SELECT COALESCE((SELECT id::text FROM ca_key_ceremonies
		WHERE tenant_id=$1 AND opener=$2 AND purpose=$3 AND threshold=$4 ORDER BY created_at DESC,id DESC LIMIT 1),'')`,
		[]any{tenantID, opener, purpose, threshold}, func(row pgx.Row) error { return row.Scan(&id) })
	return id, err
}

// ActiveRootForSignerHandle returns only an active signed root. Rotated or
// revoked authorities cannot be reselected by recovering an old ceremony.
func (s *Store) ActiveRootForSignerHandle(ctx context.Context, tenantID, handle string) (string, error) {
	var id string
	err := s.tenantQueryRow(ctx, tenantID, `SELECT COALESCE((SELECT id::text FROM ca_authorities
		WHERE tenant_id=$1 AND signer_handle=$2 AND kind='root' AND status='active' AND certificate_pem<>''),'')`,
		[]any{tenantID, handle}, func(row pgx.Row) error { return row.Scan(&id) })
	return id, err
}
