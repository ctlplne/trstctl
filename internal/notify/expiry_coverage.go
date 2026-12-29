// SPDX-License-Identifier: BUSL-1.1

package notify

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/privacyref"
	"trstctl.com/trstctl/internal/store"
)

// ExpiryPermissions checks the same built-in and tenant roles for
// configuration, dispatch, an explicit handoff and an accepted request.
func ExpiryPermissions(roles *authz.Registry, grants map[string][]string) bool {
	if roles == nil {
		return false
	}
	var read, write bool
	for name, permissions := range grants {
		role, known := roles.Role(name)
		if !known {
			role = authz.Role{Name: name}
			for _, permission := range permissions {
				role.Permissions = append(role.Permissions, authz.Permission(permission))
			}
		}
		read = read || role.Allows(authz.NotificationsRead)
		write = write || role.Allows(authz.NotificationsWrite)
	}
	return read && write
}

func (e *ExpiryOwners) interimContactTx(ctx context.Context, tx pgx.Tx, tenant string, c store.ExpiryContact) (bool, error) {
	grants, err := e.store.LockExpiryBackupRolesTx(ctx, tx, tenant, privacyref.SubjectRef(tenant, c.Subject), c.Sequence)
	return ExpiryPermissions(e.roles, grants), err
}

// InterimPairReady requires two distinct, currently authorized people.
// A group mailbox cannot become the primary for an unassigned certificate.
func (e *ExpiryOwners) InterimPairReady(ctx context.Context, tenant string, owner store.Owner, now time.Time) (bool, error) {
	if e == nil || tenant == "" || owner.TenantID != tenant || owner.Kind != store.OwnerUser || !owner.OwnershipCurrent(now, e.cadence) {
		return false, nil
	}
	chain, err := store.OwnerEscalationChain(owner.EscalationChain)
	if err != nil || len(chain) == 0 {
		return false, nil
	}
	ready := false
	err = e.store.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
		contacts, err := e.eligibleContactsTx(ctx, tx, tenant, owner, chain)
		if err != nil {
			return err
		}
		if len(contacts) < 2 || contacts[0].Position != 0 {
			return nil
		}
		for _, c := range contacts[:2] {
			ok, err := e.interimContactTx(ctx, tx, tenant, c)
			if err != nil || !ok {
				return err
			}
		}
		ready = true
		return nil
	})
	return ready, err
}

// WithoutUnassignedContacts protects retries of team alerts created
// before unassigned notices stopped storing unrelated directory entries.
// Keep the original outbox bytes for delivery receipt verification.
func (a Alert) WithoutUnassignedContacts() Alert {
	if a.Kind == KindCertificateExpiry && a.OwnerID == "" {
		a.EscalationRecipients = nil
		a.OwnerName = ""
		a.OwnerEmail = ""
	}
	return a
}

func InterimExpiryInstructions(position int, due time.Time) string {
	role := "interim responder"
	if position > 0 {
		role = "interim backup and the next responder"
	}
	return "This certificate has no permanent owner. You are the " + role + ". Accept responsibility in Alerts and delivery by " + due.UTC().Format(time.RFC3339) + ". Arrange permanent ownership, check renewal and verify each endpoint."
}
