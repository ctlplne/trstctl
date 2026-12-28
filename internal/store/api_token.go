// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/privacy"
)

// DelegatedTokenMinterMatches finds every authenticated minter in a retained
// token's chain, including revoked tokens. Old approval requests did not store
// the token ID, so any cross-subject token for that requester must fence its
// minter from acting as an independent reviewer. An old delegated token with
// no recorded minter makes every proposed reviewer conflict: the old request
// must be reopened under an independently identifiable requester. Subject
// references survive privacy erasure; every lookup is tenant-scoped.
func (s *Store) DelegatedTokenMinterMatches(ctx context.Context, tenantID, requester string, reviewers []string) (bool, error) {
	var matched bool
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		matched, err = s.DelegatedTokenMinterMatchesTx(ctx, tx, tenantID, requester, reviewers)
		return err
	})
	return matched, err
}

// OwnRequestTx reports whether a request counts as principal's own: principal made it, or an
// API token that principal created did, such as the one a script or an assistant uses, or a
// schedule that principal made. Nobody
// approves such a request as a second person. The only operator of a tenant approves it as
// their own, with the single-operator mark.
func (s *Store) OwnRequestTx(ctx context.Context, tx pgx.Tx, tenantID, requester, principal string) (bool, error) {
	return s.DelegatedTokenMinterMatchesTx(ctx, tx, tenantID, requester, []string{principal})
}

// OwnRequest is OwnRequestTx in a tenant read of its own.
func (s *Store) OwnRequest(ctx context.Context, tenantID, requester, principal string) (bool, error) {
	return s.DelegatedTokenMinterMatches(ctx, tenantID, requester, []string{principal})
}

// DelegatedTokenMinterMatchesTx is the transaction-local form for approval
// recorders that already hold the request row lock.
func (s *Store) DelegatedTokenMinterMatchesTx(ctx context.Context, tx pgx.Tx, tenantID, requester string, reviewers []string) (bool, error) {
	if requester == "" || len(reviewers) == 0 {
		return false, nil
	}
	for _, reviewer := range reviewers {
		if authz.SameApprovalPrincipal(requester, reviewer) {
			return true, nil
		}
	}
	// What a provider's person asked for in a work session is that person's own, under
	// their account here, its mail address and the tokens made with it.
	if person, ok := authz.ProviderPerson(requester); ok {
		requester = person
		for _, reviewer := range reviewers {
			var email string
			err := tx.QueryRow(ctx, `SELECT email FROM tenant_members WHERE tenant_id=$1 AND subject_ref=$2`,
				tenantID, privacy.SubjectRef(tenantID, reviewer)).Scan(&email)
			if err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return false, fmt.Errorf("store: read the approver's mail address: %w", err)
			}
			if strings.EqualFold(email, person) {
				return true, nil
			}
		}
	}
	requesterRef := privacy.SubjectRef(tenantID, requester)
	ownerRef := requesterRef
	if owner, ok := authz.BundleRunPrincipal(requester); ok {
		ownerRef = privacy.SubjectRef(tenantID, owner)
	}
	// Behind a schedule stands the person who made it.
	if maker, names, err := secretRotationScheduleMakerTx(ctx, tx, tenantID, requester); err != nil {
		return false, err
	} else if maker != "" {
		requesterRef, ownerRef = maker, maker
		for _, reviewer := range reviewers {
			if privacy.SubjectRef(tenantID, reviewer) == maker ||
				slices.ContainsFunc(names, func(name string) bool { return authz.SameApprovalPrincipal(name, reviewer) }) {
				return true, nil
			}
		}
	}
	var unknownMinter bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (
	    SELECT 1 FROM api_tokens
	     WHERE tenant_id=$1 AND subject_ref IN ($2,$3) AND delegated AND btrim(minted_by_ref)=''
	)`, tenantID, requesterRef, ownerRef).Scan(&unknownMinter); err != nil {
		return false, fmt.Errorf("store: read historical delegated token provenance: %w", err)
	}
	if unknownMinter {
		return true, nil
	}
	rows, err := tx.Query(ctx, `WITH RECURSIVE minter_lineage(ref, name) AS (
	    SELECT minted_by_ref, minted_by FROM api_tokens
	     WHERE tenant_id=$1 AND subject_ref IN ($2,$3) AND minted_by_ref<>'' AND minted_by_ref<>subject_ref
	    UNION
	    SELECT t.minted_by_ref, t.minted_by FROM api_tokens AS t JOIN minter_lineage AS m ON t.subject_ref=m.ref
	     WHERE t.tenant_id=$1 AND t.minted_by_ref<>'' AND t.minted_by_ref<>t.subject_ref
	) SELECT ref, name FROM minter_lineage LIMIT 1025`, tenantID, requesterRef, ownerRef)
	if err != nil {
		return false, fmt.Errorf("store: read delegated token lineage: %w", err)
	}
	type minterIdentity struct{ ref, name string }
	minters := make([]minterIdentity, 0)
	for rows.Next() {
		var minter minterIdentity
		if err := rows.Scan(&minter.ref, &minter.name); err != nil {
			rows.Close()
			return false, err
		}
		minters = append(minters, minter)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return false, err
	}
	rows.Close()
	// An assistant acts for the person its key names, as much as for who made the key.
	named, err := tx.Query(ctx, `SELECT o.email, o.name FROM api_tokens AS t
	     JOIN owners AS o ON o.tenant_id=t.tenant_id AND o.id::text=t.owner_id
	    WHERE t.tenant_id=$1 AND t.subject_ref IN ($2,$3) AND t.owner_id<>'' AND o.email<>'' LIMIT 1025`,
		tenantID, requesterRef, ownerRef)
	if err != nil {
		return false, fmt.Errorf("store: read who an assistant key names: %w", err)
	}
	for named.Next() {
		var email, name string
		if err := named.Scan(&email, &name); err != nil {
			named.Close()
			return false, err
		}
		minters = append(minters, minterIdentity{ref: privacy.SubjectRef(tenantID, email), name: email})
	}
	named.Close()
	if err := named.Err(); err != nil {
		return false, err
	}
	if len(minters) > 1024 {
		return false, fmt.Errorf("store: delegated token lineage exceeds review bound")
	}
	if len(minters) == 0 {
		return false, nil
	}
	identifiers := make([]string, 0, 3*len(reviewers))
	for _, reviewer := range reviewers {
		if owner, ok := authz.BundleRunPrincipal(reviewer); ok {
			reviewer = owner
		}
		if reviewer == "" {
			continue
		}
		identifiers = append(identifiers, reviewer)
		var email, displayName string
		err := tx.QueryRow(ctx, `SELECT email, display_name FROM tenant_members WHERE tenant_id=$1 AND subject_ref=$2`,
			tenantID, privacy.SubjectRef(tenantID, reviewer)).Scan(&email, &displayName)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return false, fmt.Errorf("store: read reviewer member identifiers: %w", err)
		}
		if err == nil {
			identifiers = append(identifiers, email, displayName)
		}
	}
	for _, minter := range minters {
		for _, identifier := range identifiers {
			identifier = strings.TrimSpace(identifier)
			if identifier != "" && (privacy.SubjectRef(tenantID, identifier) == minter.ref || strings.EqualFold(identifier, minter.name)) {
				return true, nil
			}
		}
	}
	return false, nil
}

// APITokenRecord is a stored API token: its identity, scopes, and expiry, plus
// the hash of its secret. The secret itself is never stored.
type APITokenRecord struct {
	ID        string
	TenantID  string
	TokenHash string
	Subject   string
	MintedBy  string
	// MadeOnHostBy and MadeOnHost are the operating-system user and the host name of the host
	// command that made the token; both are empty for any other token.
	MadeOnHostBy string
	MadeOnHost   string
	// MintedVia is the token or machine session the caller used to mint this
	// token (M0021).
	MintedVia string
	// Origin is where the token was minted: APITokenOriginAPI or
	// APITokenOriginHostCLI. Read it through EffectiveOrigin.
	Origin string
	Scopes []string
	// LimitAuthorityID and LimitProfileName limit the token to one certificate authority and
	// one certificate rule. Both are empty for a token without a limit.
	LimitAuthorityID string
	LimitProfileName string
	ExpiresAt        *time.Time
	CreatedAt        time.Time
	RevokedAt        *time.Time
	RevokedBy        string
	RevocationReason string
	// Delegated is true when someone other than Subject minted the token through
	// the served API (F262). Rows projected before migration 0231, and rows
	// seeded outside the event log, read as false.
	Delegated bool
	// EventSequence orders this bearer against a durable subject offboard fence.
	// It is populated by the projector and is not secret material.
	EventSequence uint64
	// OwnerID names the owner record that answers for an assistant key, when the key
	// names one. MintedBy is the person who made it.
	OwnerID string
	// Member is the current authority of the member the token was made for. Only
	// LookupAPITokenByHash reads it, and leaves it nil for a row whose subject reference is not
	// the one this release writes; MemberSessionAuthority then answers.
	Member *TokenMember
}

// assistantKeyHashPrefix starts the stored hash of a key for an assistant (auth.HashAssistantKey,
// repeated here because the store may not import the auth layer).
const assistantKeyHashPrefix = "assistant:"

// Assistant reports whether the record is a key for an assistant.
func (r APITokenRecord) Assistant() bool {
	return strings.HasPrefix(r.TokenHash, assistantKeyHashPrefix)
}

// TokenMember is what MemberSessionAuthority reads, without the source of browser logins.
type TokenMember struct {
	Roles          []string
	Status         string
	Found, Pending bool
	// SignIn is the last sign-in of a person who made this key for themselves,
	// nil for another key or a subject that never signed in.
	SignIn *LastSignIn
	// RefusedAt is when their source refused them after their last sign-in.
	RefusedAt *time.Time
}

// Whatever uses an API token stops when the token ends. Its users hear of that in the last
// quarter of its life, at most apiTokenNotice ahead. A token made for less than
// apiTokenNoticeLife is meant to end, and says nothing.
const (
	apiTokenNotice     = 14 * 24 * time.Hour
	apiTokenNoticeLife = 7 * 24 * time.Hour
)

// EndsSoon reports whether the token should be replaced now. APITokensEndingSoon applies
// the same rule.
func (r APITokenRecord) EndsSoon(now time.Time) bool {
	if r.RevokedAt != nil || r.ExpiresAt == nil || !r.ExpiresAt.After(now) {
		return false
	}
	life := r.ExpiresAt.Sub(r.CreatedAt)
	return life >= apiTokenNoticeLife && r.ExpiresAt.Sub(now) <= min(apiTokenNotice, life/4)
}

// APITokensEndingSoon counts the API tokens that should be replaced now.
func (s *Store) APITokensEndingSoon(ctx context.Context, now time.Time) (count int64, err error) {
	err = s.pool.QueryRow(ctx,
		//trstctl:system-query — cross-tenant by design: a deployment-wide count for the metrics; no tenant, subject or token leaves the query.
		`SELECT count(*) FROM api_tokens
		  WHERE revoked_at IS NULL AND expires_at > $1::timestamptz AND expires_at - created_at >= $2::interval
		    AND expires_at - $1::timestamptz <= least($3::interval, (expires_at - created_at) / 4)`,
		now, apiTokenNoticeLife, apiTokenNotice).Scan(&count)
	return count, err
}

// Where a token was minted.
const (
	// APITokenOriginAPI is a token minted through the served API.
	APITokenOriginAPI = "api"
	// APITokenOriginHostCLI is a token minted by `trstctl token create` on the
	// deployment host, or by a credential that was itself minted that way.
	APITokenOriginHostCLI = "host_cli"
)

// hostTokenMinter is the fixed system actor `trstctl token create` appends
// events under (eventspec.LocalTokenCreateActor, repeated here because the
// store may not import the event layer).
const hostTokenMinter = "trstctl:local-token-create" // #nosec G101 -- the fixed name of a system actor, not a credential (CWE-798)

// EffectiveOrigin is the token's origin. A row projected before the origin
// column existed reads as api, so a token whose minter is the host-command
// actor is host-origin whatever the column says.
func (r APITokenRecord) EffectiveOrigin() string {
	if r.Origin == APITokenOriginHostCLI || r.MintedBy == hostTokenMinter {
		return APITokenOriginHostCLI
	}
	return APITokenOriginAPI
}

// CreateAPIToken inserts a token in its tenant context (RLS-enforced), with a
// server-generated id. The caller supplies the precomputed token hash.
func (s *Store) CreateAPIToken(ctx context.Context, r APITokenRecord) (APITokenRecord, error) {
	scopes := r.Scopes
	if scopes == nil {
		scopes = []string{}
	}
	minterRef := ""
	if r.MintedBy != "" {
		minterRef = privacy.SubjectRef(r.TenantID, r.MintedBy)
	}
	err := s.WithTenant(ctx, r.TenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx,
			`INSERT INTO api_tokens (id, tenant_id, token_hash, subject, subject_ref, scopes, expires_at, minted_by, minted_by_ref, origin)
			 VALUES (gen_random_uuid(), $1, $2, $3, $4, $5, $6, $7, $8, $9)
			 RETURNING id::text, created_at`,
			r.TenantID, r.TokenHash, r.Subject, privacy.SubjectRef(r.TenantID, r.Subject), scopes, r.ExpiresAt, r.MintedBy, minterRef, r.EffectiveOrigin()).Scan(&r.ID, &r.CreatedAt)
	})
	return r, err
}

// ApplyAPITokenCreatedTx projects an api_token.created event into the token read
// model. The token secret itself is never in this row or the event; only its
// lookup hash is stored.
func (s *Store) ApplyAPITokenCreatedTx(ctx context.Context, tx pgx.Tx, r APITokenRecord) error {
	if r.EventSequence > 1<<63-1 {
		return errors.New("store: API-token source sequence exceeds PostgreSQL bigint")
	}
	scopes := r.Scopes
	if scopes == nil {
		scopes = []string{}
	}
	minterRef := ""
	if r.MintedBy != "" {
		minterRef = privacy.SubjectRef(r.TenantID, r.MintedBy)
	}
	hostRef := ""
	if r.MadeOnHostBy != "" {
		hostRef = privacy.SubjectRef(r.TenantID, r.MadeOnHostBy)
	}
	if err := lockUpsertArbiterTx(ctx, tx, "api_tokens", r.TenantID, r.ID); err != nil {
		return err
	}
	tag, err := tx.Exec(ctx,
		`INSERT INTO api_tokens (id, tenant_id, token_hash, subject, subject_ref, scopes, expires_at, created_at, delegated, minted_by, minted_by_ref, minted_via, origin, revoked_at,
		                         made_on_host_by, made_on_host_by_ref, made_on_host, limit_authority_id, limit_profile_name, owner_id)
		 VALUES ($1, $2, $3,
		   CASE WHEN EXISTS (SELECT 1 FROM privacy_subject_erasures AS e
		                     WHERE e.tenant_id = $2 AND e.subject_ref = $5::char(64))
		        THEN 'erased:' || left($5, 12) ELSE $4 END,
		   $5::char(64), $6, $7, $8::timestamptz, $9,
		   CASE WHEN EXISTS (SELECT 1 FROM privacy_subject_erasures AS e
		                     WHERE e.tenant_id = $2 AND e.subject_ref = $12::char(64))
		        THEN 'erased:' || left($12, 12) ELSE $11 END, $12::char(64), $13, $14,
		   CASE WHEN EXISTS (SELECT 1 FROM privacy_subject_erasures AS e
		                     WHERE e.tenant_id = $2 AND e.subject_ref IN ($5::char(64), $12::char(64)))
		          OR ($13 <> '' AND EXISTS (SELECT 1 FROM api_tokens AS via
		                     WHERE via.tenant_id = $2 AND via.id::text = $13 AND via.revoked_at IS NOT NULL))
		          OR EXISTS (SELECT 1 FROM tenant_member_offboard_commands AS c
		                     WHERE c.tenant_id = $2 AND c.subject_ref IN ($5::char(64), $12::char(64))
		                       AND c.last_event_sequence >= $10::bigint) THEN $8::timestamptz ELSE NULL END,
		   CASE WHEN EXISTS (SELECT 1 FROM privacy_subject_erasures AS e
		                     WHERE e.tenant_id = $2 AND e.subject_ref = $16::char(64))
		        THEN 'erased:' || left($16, 12) ELSE $15 END, $16::char(64), $17, $18, $19, $20)
		 ON CONFLICT (id) DO UPDATE
		    SET token_hash = EXCLUDED.token_hash,
		        subject = EXCLUDED.subject,
		        subject_ref = EXCLUDED.subject_ref,
		        scopes = EXCLUDED.scopes,
		        expires_at = EXCLUDED.expires_at,
		        created_at = EXCLUDED.created_at,
		        delegated = EXCLUDED.delegated,
		        minted_by = EXCLUDED.minted_by,
		        minted_by_ref = EXCLUDED.minted_by_ref,
		        minted_via = EXCLUDED.minted_via,
		        origin = EXCLUDED.origin,
		        made_on_host_by = EXCLUDED.made_on_host_by,
		        made_on_host_by_ref = EXCLUDED.made_on_host_by_ref,
		        made_on_host = EXCLUDED.made_on_host,
		        limit_authority_id = EXCLUDED.limit_authority_id,
		        limit_profile_name = EXCLUDED.limit_profile_name,
		        owner_id = EXCLUDED.owner_id,
		        revoked_at = COALESCE(api_tokens.revoked_at, EXCLUDED.revoked_at)
		  WHERE api_tokens.tenant_id = EXCLUDED.tenant_id`,
		r.ID, r.TenantID, r.TokenHash, r.Subject, privacy.SubjectRef(r.TenantID, r.Subject), scopes, r.ExpiresAt, r.CreatedAt, r.Delegated, strconv.FormatUint(r.EventSequence, 10), r.MintedBy, minterRef, r.MintedVia, r.EffectiveOrigin(), r.MadeOnHostBy, hostRef, r.MadeOnHost, r.LimitAuthorityID, r.LimitProfileName, r.OwnerID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return fmt.Errorf("store: API token id is already owned by another tenant")
	}
	return nil
}

// ApplyAPITokenRevokedTx projects an api_token.revoked event. Replaying it is
// idempotent: the first revocation timestamp wins.
func (s *Store) ApplyAPITokenRevokedTx(ctx context.Context, tx pgx.Tx, tenantID, id, revokedBy, reason string, at time.Time) error {
	_, err := tx.Exec(ctx,
		`UPDATE api_tokens
		    SET revoked_at = COALESCE(revoked_at, $3),
		        revoked_by = CASE WHEN revoked_by = '' THEN $4 ELSE revoked_by END,
		        revocation_reason = CASE WHEN revocation_reason = '' THEN $5 ELSE revocation_reason END
		  WHERE tenant_id = $1 AND id = $2`,
		tenantID, id, at, revokedBy, reason)
	if err != nil {
		return err
	}
	return s.ApplyVaultCubbyholeTokenRevokedTx(ctx, tx, tenantID, id)
}

// ApplyAPITokensMintedViaRevokedTx revokes every token minted with the
// credential id, and every token those minted in turn (M0021).
func (s *Store) ApplyAPITokensMintedViaRevokedTx(ctx context.Context, tx pgx.Tx, tenantID, id, revokedBy, reason string, at time.Time) error {
	_, err := tx.Exec(ctx,
		`WITH RECURSIVE minted AS (
		     SELECT t.id FROM api_tokens AS t WHERE t.tenant_id = $1 AND t.minted_via = $2
		     UNION
		     SELECT t.id FROM api_tokens AS t JOIN minted AS m ON t.minted_via = m.id::text WHERE t.tenant_id = $1
		 )
		 UPDATE api_tokens
		    SET revoked_at = COALESCE(revoked_at, $3),
		        revoked_by = CASE WHEN revoked_by = '' THEN $4 ELSE revoked_by END,
		        revocation_reason = CASE WHEN revocation_reason = '' THEN $5 ELSE revocation_reason END
		  WHERE tenant_id = $1 AND id IN (SELECT id FROM minted)`,
		tenantID, id, at, revokedBy, reason)
	if err != nil {
		return err
	}
	// The cubbyholes of every revoked descendant go too, not only the direct
	// children's.
	_, err = tx.Exec(ctx,
		`WITH RECURSIVE minted AS (
		     SELECT t.id, t.token_hash FROM api_tokens AS t WHERE t.tenant_id = $1 AND t.minted_via = $2
		     UNION
		     SELECT t.id, t.token_hash FROM api_tokens AS t JOIN minted AS m ON t.minted_via = m.id::text WHERE t.tenant_id = $1
		 )
		 DELETE FROM vault_cubbyhole AS c USING minted AS m
		  WHERE c.tenant_id = $1 AND c.token_sha256 = m.token_hash`, tenantID, id)
	return err
}

// ApplyMachineSessionMintedTokensRevokedTx revokes the tokens minted with id
// when id is a machine session; any other token id is left alone (M0021).
func (s *Store) ApplyMachineSessionMintedTokensRevokedTx(ctx context.Context, tx pgx.Tx, tenantID, id, revokedBy, reason string, at time.Time) error {
	var isSession bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM machine_sessions WHERE tenant_id = $1 AND id::text = $2)`,
		tenantID, id).Scan(&isSession); err != nil || !isSession {
		return err
	}
	return s.ApplyAPITokensMintedViaRevokedTx(ctx, tx, tenantID, id, revokedBy, reason, at)
}

// ApplyAPITokensRevokedForSubjectTx projects member offboarding by revoking
// tokens owned or minted by the departing subject.
func (s *Store) ApplyAPITokensRevokedForSubjectTx(ctx context.Context, tx pgx.Tx, tenantID, subject, revokedBy, reason string, at time.Time) error {
	_, err := tx.Exec(ctx,
		`UPDATE api_tokens
		    SET revoked_at = COALESCE(revoked_at, $3),
		        revoked_by = CASE WHEN revoked_by = '' THEN $4 ELSE revoked_by END,
		        revocation_reason = CASE WHEN revocation_reason = '' THEN $5 ELSE revocation_reason END
		  WHERE tenant_id = $1 AND (subject_ref = $2 OR minted_by_ref = $2) AND revoked_at IS NULL`,
		tenantID, privacy.SubjectRef(tenantID, subject), at, revokedBy, reason)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx,
		`DELETE FROM vault_cubbyhole AS c USING api_tokens AS t
		  WHERE c.tenant_id = $1 AND t.tenant_id = $1
		    AND (t.subject_ref = $2 OR t.minted_by_ref = $2)
		    AND c.token_sha256 = t.token_hash`,
		tenantID, privacy.SubjectRef(tenantID, subject))
	return err
}

// GetAPIToken loads one token row in its tenant context.
func (s *Store) GetAPIToken(ctx context.Context, tenantID, id string) (APITokenRecord, error) {
	var r APITokenRecord
	err := s.tenantQueryRow(ctx, tenantID,
		`SELECT id::text, tenant_id::text, token_hash, subject, scopes, expires_at, created_at,
			        revoked_at, revoked_by, revocation_reason, minted_by, minted_via, origin,
			        limit_authority_id, limit_profile_name, owner_id
			   FROM api_tokens WHERE tenant_id = $1 AND id = $2`,
		[]any{tenantID, id}, func(row pgx.Row) error {
			return row.Scan(&r.ID, &r.TenantID, &r.TokenHash, &r.Subject, &r.Scopes, &r.ExpiresAt, &r.CreatedAt, &r.RevokedAt, &r.RevokedBy, &r.RevocationReason, &r.MintedBy, &r.MintedVia, &r.Origin,
				&r.LimitAuthorityID, &r.LimitProfileName, &r.OwnerID)
		})
	return r, err
}

// CountActiveAPITokensForSubject returns how many bearer credentials offboarding
// will revoke for a subject as either holder or minter.
func (s *Store) CountActiveAPITokensForSubject(ctx context.Context, tenantID, subject string) (int, error) {
	var n int
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx,
			`SELECT count(*) FROM api_tokens WHERE tenant_id = $1 AND (subject_ref = $2 OR minted_by_ref = $2) AND revoked_at IS NULL`,
			tenantID, privacy.SubjectRef(tenantID, subject)).Scan(&n)
	})
	return n, err
}

// ListOwnAPIKeysPage returns the keys that are a person's own: those made for their
// name, and those they made for their assistants, whose names start with assistantPrefix.
func (s *Store) ListOwnAPIKeysPage(ctx context.Context, tenantID, afterID, person, assistantPrefix string, includeRevoked bool, limit int) ([]APITokenRecord, error) {
	return s.listAPITokens(ctx, tenantID, afterID,
		`(subject = $3 OR (minted_by = $3 AND starts_with(subject, $6)))`, person, includeRevoked, limit, assistantPrefix)
}

// APITokenSubjectOfAnother reports whether somebody other than person made a key under
// this subject that still counts.
func (s *Store) APITokenSubjectOfAnother(ctx context.Context, tenantID, subject, person string) (bool, error) {
	var taken bool
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM api_tokens WHERE tenant_id = $1 AND subject = $2 AND minted_by <> $3
			AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > now()))`, tenantID, subject, person).Scan(&taken)
	})
	return taken, err
}

// ListAPITokensPage returns a tenant-scoped page of token metadata. It never
// returns token secrets.
func (s *Store) ListAPITokensPage(ctx context.Context, tenantID, afterID, subject string, includeRevoked bool, limit int) ([]APITokenRecord, error) {
	return s.listAPITokens(ctx, tenantID, afterID, `($3 = '' OR subject = $3)`, subject, includeRevoked, limit)
}

// listAPITokens pages the keys that match, a fixed condition on the parameter $3.
func (s *Store) listAPITokens(ctx context.Context, tenantID, afterID, match, value string, includeRevoked bool, limit int, more ...any) ([]APITokenRecord, error) {
	var out []APITokenRecord
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`SELECT id::text, tenant_id::text, token_hash, subject, scopes, expires_at, created_at,
			        revoked_at, revoked_by, revocation_reason, minted_by, origin, made_on_host_by, made_on_host,
			        limit_authority_id, limit_profile_name, owner_id
			   FROM api_tokens
			  WHERE tenant_id = $1
			    AND id > $2
			    AND `+match+`
			    AND ($4 OR revoked_at IS NULL)
			    AND ($4 OR expires_at IS NULL OR expires_at > now())
			  ORDER BY api_tokens.id LIMIT $5`,
			append([]any{tenantID, afterID, value, includeRevoked, limit}, more...)...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r APITokenRecord
			if err := rows.Scan(&r.ID, &r.TenantID, &r.TokenHash, &r.Subject, &r.Scopes, &r.ExpiresAt, &r.CreatedAt, &r.RevokedAt, &r.RevokedBy, &r.RevocationReason, &r.MintedBy, &r.Origin, &r.MadeOnHostBy, &r.MadeOnHost,
				&r.LimitAuthorityID, &r.LimitProfileName, &r.OwnerID); err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

// ListExpiredAPITokens returns active API tokens whose server-side expiry has
// passed. Leaseworker runs before a request tenant is known, so this is a bounded
// system sweep that returns each row's owning tenant for event-sourced revocation.
func (s *Store) ListExpiredAPITokens(ctx context.Context, now time.Time, limit int) ([]APITokenRecord, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.pool.Query(ctx,
		//trstctl:system-query — leaseworker sweeps expired API tokens across tenants before any request tenant exists; it returns tenant_id and then revokes through tenant-scoped event commands. Cross-tenant by design; bounded by LIMIT and carries no raw token material (AN-1 exemption).
		`SELECT id::text, tenant_id::text, token_hash, subject, scopes, expires_at, created_at,
		        revoked_at, revoked_by, revocation_reason, minted_by
		   FROM api_tokens
		  WHERE expires_at IS NOT NULL
		    AND expires_at <= $1
		    AND revoked_at IS NULL
		  ORDER BY expires_at, id
		  LIMIT $2`,
		now, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []APITokenRecord
	for rows.Next() {
		var r APITokenRecord
		if err := rows.Scan(&r.ID, &r.TenantID, &r.TokenHash, &r.Subject, &r.Scopes, &r.ExpiresAt, &r.CreatedAt, &r.RevokedAt, &r.RevokedBy, &r.RevocationReason, &r.MintedBy); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// LookupAPITokenByHash finds a token by its hash. Authentication runs before any
// tenant context is known, so this is a system operation (the token's hash is a
// globally unique, high-entropy secret); it returns the token's tenant. It
// returns pgx.ErrNoRows (see IsNotFound) when no such token exists. Every request
// then needs the authority of the member the token was made for, so it comes along.
func (s *Store) LookupAPITokenByHash(ctx context.Context, hash string) (APITokenRecord, error) {
	var r APITokenRecord
	var member TokenMember
	var subjectRef string
	var status *string
	var signIn struct {
		roles   []string
		at      *time.Time
		seconds *int64
		refused *time.Time
	}
	err := s.pool.QueryRow(ctx,
		//trstctl:system-query — auth runs before any tenant is known; the lookup is keyed by the globally-unique, high-entropy token hash and returns the owning tenant. Cross-tenant by design; runs on the pool, not under RLS (AN-1 exemption).
		`SELECT t.id::text, t.tenant_id::text, token_hash, t.subject, scopes, expires_at, created_at,
		        revoked_at, revoked_by, revocation_reason, COALESCE(delegated, false), minted_by, origin,
		        t.limit_authority_id, t.limit_profile_name,
		        COALESCE(t.subject_ref, ''), member.roles, member.status, EXISTS (
		          SELECT 1 FROM tenant_member_upsert_commands AS c
		           WHERE c.tenant_id = t.tenant_id AND c.subject_ref = t.subject_ref AND c.status = 'pending'),
		        signin.roles, signin.last_signed_in_at, signin.max_age, signin.refused
		   FROM api_tokens AS t
		   LEFT JOIN LATERAL (SELECT p.roles, p.last_signed_in_at, COALESCE(k.sign_in_max_age_seconds, $2::bigint) AS max_age,
		                             p.provider_refused_at AS refused
		                        FROM sso_people AS p LEFT JOIN tenant_personal_keys AS k ON k.tenant_id = p.tenant_id
		                       WHERE p.tenant_id = t.tenant_id AND p.subject = t.subject AND t.minted_by = t.subject) AS signin ON true
		   LEFT JOIN LATERAL (SELECT m.roles, m.status FROM tenant_members AS m
		                       WHERE m.tenant_id = t.tenant_id AND m.subject = t.subject) AS member ON true
		  WHERE t.token_hash = $1 AND t.revoked_at IS NULL
		    AND NOT (COALESCE(t.delegated, false) AND btrim(t.minted_by_ref) = '')
		    AND NOT EXISTS (
		      SELECT 1 FROM api_token_revocation_commands AS c
		       WHERE c.tenant_id = t.tenant_id AND c.token_id = t.id
		    )
		    AND NOT EXISTS (
		      SELECT 1 FROM tenant_member_offboard_commands AS c
		      LEFT JOIN tenant_members AS m ON m.tenant_id = c.tenant_id AND m.subject_ref = c.subject_ref
		       WHERE c.tenant_id = t.tenant_id AND c.subject_ref IN (t.subject_ref, t.minted_by_ref)
		         AND (c.status = 'pending' OR m.status IS DISTINCT FROM 'active')
		    )
		    AND NOT EXISTS (
		      SELECT 1 FROM tenant_members AS m
		       WHERE m.tenant_id = t.tenant_id AND m.subject_ref IN (t.subject_ref, t.minted_by_ref)
		         AND m.status = 'offboarded'
		    )
		    AND NOT EXISTS (
		      SELECT 1 FROM privacy_subject_erasure_preparations AS p
		       WHERE p.tenant_id = t.tenant_id AND p.subject_ref IN (t.subject_ref, t.minted_by_ref)
		    )`, hash, int64(DefaultPersonalKeySignInAge/time.Second)).
		Scan(&r.ID, &r.TenantID, &r.TokenHash, &r.Subject, &r.Scopes, &r.ExpiresAt, &r.CreatedAt, &r.RevokedAt, &r.RevokedBy, &r.RevocationReason, &r.Delegated, &r.MintedBy, &r.Origin,
			&r.LimitAuthorityID, &r.LimitProfileName,
			&subjectRef, &member.Roles, &status, &member.Pending, &signIn.roles, &signIn.at, &signIn.seconds, &signIn.refused)
	if err == nil && subjectRef == privacy.SubjectRef(r.TenantID, r.Subject) {
		member.RefusedAt = refusedSinceSignIn(signIn.at, signIn.refused)
		if status != nil {
			member.Status, member.Found = *status, true
		}
		if signIn.at != nil && signIn.seconds != nil {
			member.SignIn = &LastSignIn{Roles: signIn.roles, At: *signIn.at, MaxAge: time.Duration(*signIn.seconds) * time.Second, RefusedAt: signIn.refused}
		}
		r.Member = &member
	}
	return r, err
}
