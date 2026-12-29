// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"net/http"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/auth"
	"trstctl.com/trstctl/internal/store"
)

type memberProfileRequest struct {
	DisplayName string `json:"display_name"`
	Email       string `json:"email"`
}

// updateOwnProfile lets every member set their own display name and mail
// address. It changes nothing else: the member keeps the roles, source and
// directory binding they have, and the change is recorded as the same member
// event as any other. Role changes still go through the member route, which
// refuses a person who changes their own authority.
//
//trstctl:mutation
func (a *API) updateOwnProfile(w http.ResponseWriter, r *http.Request) {
	a.mutate(w, r, r.Header.Get("Idempotency-Key"), func(ctx context.Context, tenantID string) (int, any, error) {
		var req memberProfileRequest
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		principal, err := requestAuthzPrincipal(ctx)
		if err != nil {
			return 0, nil, err
		}
		if principal.RunID != "" || auth.ReservedSubject(principal.Subject) {
			return 0, nil, errStatus(http.StatusForbidden, "only a signed-in person can change their own contact details")
		}
		if req.DisplayName, err = plainText(req.DisplayName, 1024, "display_name"); err != nil {
			return 0, nil, err
		}
		req.Email = strings.TrimSpace(req.Email)
		if !invitationEmailOK(req.Email) {
			return 0, nil, errStatus(http.StatusBadRequest, "email must be one plain address such as name@example.com, or empty")
		}
		existing, err := a.store.GetTenantMember(ctx, tenantID, principal.Subject)
		if store.IsNotFound(err) || (err == nil && existing.Status != "active") {
			return 0, nil, errStatus(http.StatusForbidden, "you are not an active member of this tenant")
		}
		if err != nil {
			return 0, nil, err
		}
		if existing.Source == "scim" {
			return 0, nil, errStatus(http.StatusConflict, "your directory manages your contact details; change them there")
		}
		member, err := a.orch.UpsertTenantMemberWithAdmission(ctx, tenantID, store.TenantMember{
			Subject: principal.Subject, DisplayName: req.DisplayName, Email: req.Email,
			Roles: existing.Roles, Source: existing.Source, SCIM: existing.SCIM,
		}, ownProfileAdmission(a.store, existing.Roles))
		if err != nil {
			return 0, nil, err
		}
		return http.StatusOK, toMemberResponse(member), nil
	})
}

// ownProfileAdmission holds the member's authority fixed inside the command's
// transaction: the member must still be active with exactly the roles the
// change was built from.
func ownProfileAdmission(st *store.Store, roles []string) store.TenantMemberAdmission {
	return func(ctx context.Context, tx pgx.Tx, tenantID, subject string) error {
		current, status, exists, err := st.MemberAuthorityTx(ctx, tx, tenantID, subject)
		if err != nil {
			return err
		}
		if !exists || status != "active" || !sameRoleSet(current, roles) {
			return errStatus(http.StatusConflict, "your roles changed while you saved; reload and try again")
		}
		return nil
	}
}

func sameRoleSet(a, b []string) bool {
	x, y := slices.Clone(a), slices.Clone(b)
	slices.Sort(x)
	slices.Sort(y)
	return slices.Equal(x, y)
}
