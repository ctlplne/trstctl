// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// ProviderInvitationIssuer starts the issuer reference of a link that a provider made. No
// member reference starts with it.
const ProviderInvitationIssuer = "provider/"

// ErrTenantHasAdministrator is a tenant whose own people already hold it.
var ErrTenantHasAdministrator = errors.New("this organization already has an administrator, who invites further people")

// ProviderInvitation is the newest link that a provider made for a tenant.
type ProviderInvitation struct {
	ID         string     `json:"id"`
	IssuedAt   time.Time  `json:"issued_at"`
	ExpiresAt  time.Time  `json:"expires_at"`
	AcceptedAt *time.Time `json:"accepted_at,omitempty"`
}

// tenantHadAdministratorSQL is true from the moment that the tenant's own people hold it: a
// member, an administrator who signed in by any way, its own provider permissions, or an
// accepted link for an administrator. It never turns false again.
const tenantHadAdministratorSQL = `SELECT EXISTS (SELECT 1 FROM tenant_members WHERE tenant_id = $1 AND (status <> 'offboarded' OR 'admin' = ANY(roles)))
	OR EXISTS (SELECT 1 FROM sso_people WHERE tenant_id = $1 AND admin_since IS NOT NULL)
	OR EXISTS (SELECT 1 FROM tenant_provider_permissions WHERE tenant_id = $1 AND set_by_tenant IS NOT FALSE)
	OR EXISTS (SELECT 1 FROM administrator_invitations WHERE tenant_id = $1 AND accepted_at IS NOT NULL AND invited_role = 'admin')`

// TenantHadAdministratorTx reports whether a provider is too late to invite the first one.
func (s *Store) TenantHadAdministratorTx(ctx context.Context, tx pgx.Tx, tenantID string) (bool, error) {
	var had bool
	err := tx.QueryRow(ctx, tenantHadAdministratorSQL, tenantID).Scan(&had)
	return had, err
}

// TenantHadAdministrator is TenantHadAdministratorTx in its own transaction.
func (s *Store) TenantHadAdministrator(ctx context.Context, tenantID string) (bool, error) {
	var had bool
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) (err error) {
		had, err = s.TenantHadAdministratorTx(ctx, tx, tenantID)
		return err
	})
	return had, err
}

// LatestProviderInvitation reads the newest link that a provider made for the tenant.
func (s *Store) LatestProviderInvitation(ctx context.Context, tenantID string) (ProviderInvitation, bool, error) {
	var out ProviderInvitation
	found := true
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT invitation_id::text, issued_at, expires_at, accepted_at FROM administrator_invitations
			WHERE tenant_id = $1 AND starts_with(issuer_ref, $2) ORDER BY issued_sequence DESC LIMIT 1`,
			tenantID, ProviderInvitationIssuer).Scan(&out.ID, &out.IssuedAt, &out.ExpiresAt, &out.AcceptedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			found = false
			return nil
		}
		return err
	})
	return out, found && err == nil, err
}

// ApplyProviderInvitationWithdrawnTx ends an unused link of a provider at the time of the
// withdrawal.
func (s *Store) ApplyProviderInvitationWithdrawnTx(ctx context.Context, tx pgx.Tx, tenantID, id string, at time.Time) error {
	_, err := tx.Exec(ctx, `UPDATE administrator_invitations
		SET expires_at = LEAST(expires_at, GREATEST($3, issued_at + interval '1 microsecond'))
		WHERE tenant_id = $1 AND invitation_id = $2 AND accepted_at IS NULL AND starts_with(issuer_ref, $4)`,
		tenantID, id, at.UTC(), ProviderInvitationIssuer)
	return err
}

// LocalAccountsForInvitedTenant reports whether a tenant other than the installation's own has
// local accounts, because its provider made a link for its first administrator.
func (s *Store) LocalAccountsForInvitedTenant(ctx context.Context, tenantID string) (bool, error) {
	var invited bool
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM administrator_invitations WHERE tenant_id = $1 AND starts_with(issuer_ref, $2))`,
			tenantID, ProviderInvitationIssuer).Scan(&invited)
	})
	return invited, err
}
