// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/authz"
)

// ApprovalSubject is what a request changes, as far as it says who gains by it.
type ApprovalSubject struct {
	ResourceKind, ResourceID, ResourceName string
}

// Prefixes of the resource IDs of a change of roles that is not about one member.
const (
	ApprovalCustomRolePrefix = "custom-role:"
	ApprovalDirectoryPrefix  = "directory:"
)

// GainsByChangeTx says why person gains by the change, or "" when they do not. Somebody who
// gains does not count as one of its approvers: the member who gets a role, or whoever made
// the key that does; a holder of a role that gets more rights; and the person whose records
// an erasure rewrites. The members of a directory group are not known when the group's role
// is asked for; adding an approver to it is refused where it happens.
func (s *Store) GainsByChangeTx(ctx context.Context, tx pgx.Tx, tenantID string, change ApprovalSubject, person string) (string, error) {
	var gainers []string
	why := ""
	switch {
	case change.ResourceKind == "privacy_subject":
		gainers, why = []string{change.ResourceName}, "it erases the records about you"
	case change.ResourceKind != "member_role" || strings.HasPrefix(change.ResourceID, ApprovalDirectoryPrefix):
		return "", nil
	case strings.HasPrefix(change.ResourceID, ApprovalCustomRolePrefix):
		role := strings.TrimPrefix(change.ResourceID, ApprovalCustomRolePrefix)
		rows, err := tx.Query(ctx, `SELECT subject FROM (`+roleHoldersSQL+`) AS holders WHERE holders.tenant_id = $1`, tenantID, role)
		if err != nil {
			return "", err
		}
		if gainers, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
			return "", err
		}
		why = "you hold the role " + role
	default:
		gainers, why = []string{change.ResourceID}, "it gives a role to you, or to a key that you made"
	}
	for _, gainer := range gainers {
		own, err := s.OwnRequestTx(ctx, tx, tenantID, gainer, person)
		if err != nil || own {
			return why, err
		}
	}
	return "", nil
}

// WhoCanDecide lists up to few people and programs that can decide a request of this kind
// which requester made: those who hold the right, other than the requester and whoever gains
// by the change. A person is known after the first sign-in, as a member, or by a key that they
// made for themselves; no other key decides anything.
func (s *Store) WhoCanDecide(ctx context.Context, tenantID, requester string, kind authz.ApprovalKind, change ApprovalSubject, few int) ([]string, error) {
	out := []string{}
	right := kind.Right()
	if right == "" {
		return out, nil
	}
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		candidates, err := othersWhoHoldTx(ctx, tx, tenantID, requester, right, 4*few)
		if err != nil {
			return err
		}
		former, err := s.formerDecidersTx(ctx, tx, tenantID, requester, kind)
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT DISTINCT t.subject FROM api_tokens AS t
			 WHERE t.tenant_id = $1 AND t.revoked_at IS NULL AND (t.expires_at IS NULL OR t.expires_at > $2)
			   AND t.scopes && $3::text[] AND NOT COALESCE(t.delegated, false) AND t.token_hash NOT LIKE 'assistant:%'
			   AND t.minted_by_ref = t.subject_ref AND COALESCE(t.origin, '') <> $5
			   AND NOT EXISTS (SELECT 1 FROM tenant_members m WHERE m.tenant_id = $1 AND m.subject = t.subject)
			 ORDER BY t.subject LIMIT $4`, tenantID, time.Now().UTC(), authz.PermissionsGranting(right), 4*few, APITokenOriginHostCLI)
		if err != nil {
			return err
		}
		keyHolders, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		for _, candidate := range slices.Concat(candidates, former, keyHolders) {
			if len(out) >= few || slices.Contains(out, candidate) {
				continue
			}
			own, err := s.OwnRequestTx(ctx, tx, tenantID, requester, candidate)
			if err != nil {
				return err
			}
			if own {
				continue
			}
			why, err := s.GainsByChangeTx(ctx, tx, tenantID, change, candidate)
			if err != nil {
				return err
			}
			if why == "" {
				out = append(out, candidate)
			}
		}
		return nil
	})
	return out, err
}
