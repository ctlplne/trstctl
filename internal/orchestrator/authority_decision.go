// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// Where two people decide, the decision about who may decide or administer stands where its
// event is written, so that no way to the write can leave it out.

// AuthorityRules says whether a second person decides such a change, and which roles the
// installation configures besides the tenant's own.
type AuthorityRules struct {
	TwoPeople bool
	Roles     *authz.Registry
	// ByRule reports whether a group rule of an identity provider gives the role, so that
	// people who have not signed in yet can get it too.
	ByRule func(ctx context.Context, tenantID, role string) (bool, error)
}

// GovernAuthority sets the rules. It is set once, while the program is assembled.
func (o *Orchestrator) GovernAuthority(rules AuthorityRules) { o.authority = rules }

// ErrDecisionRequired refuses a change of who may decide or administer that carries no
// decision, where two people decide.
var ErrDecisionRequired = errors.New("a second person decides who gets the right to decide or to administer; this change has no such decision")

type authorityDecisionKey struct{}

type authorityDecision struct {
	resource string
	names    []string
}

// MemberDecision and RoleDecision name what a decision is about.
func MemberDecision(subject string) string { return "member:" + strings.TrimSpace(subject) }

// RoleDecision names a change of a custom role.
func RoleDecision(name string) string { return "role:" + name }

// WithAuthorityDecision records in ctx that the change of resource was decided: the roles a
// member gets, or the rights a role gains. Only the code that records the decision calls it.
func WithAuthorityDecision(ctx context.Context, resource string, names ...string) context.Context {
	held, _ := ctx.Value(authorityDecisionKey{}).([]authorityDecision)
	return context.WithValue(ctx, authorityDecisionKey{},
		append(slices.Clone(held), authorityDecision{resource: resource, names: slices.Clone(names)}))
}

func requireDecided(ctx context.Context, resource string, names []string) error {
	held, _ := ctx.Value(authorityDecisionKey{}).([]authorityDecision)
	for _, name := range names {
		if !slices.ContainsFunc(held, func(d authorityDecision) bool { return d.resource == resource && slices.Contains(d.names, name) }) {
			return ErrDecisionRequired
		}
	}
	return nil
}

// governingRolesTx returns which of the roles can decide a request or administer.
func (o *Orchestrator) governingRolesTx(ctx context.Context, tx pgx.Tx, tenantID string, names []string) ([]string, error) {
	var out []string
	for _, name := range names {
		var permissions []authz.Permission
		configured := false
		if o.authority.Roles != nil {
			var role authz.Role
			role, configured = o.authority.Roles.Role(name)
			permissions = role.Permissions
		}
		if !configured {
			own, err := o.store.MemberCustomRolePermissionsTx(ctx, tx, tenantID, strings.TrimSpace(name))
			if err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return nil, err
			}
			for _, p := range own {
				permissions = append(permissions, authz.Permission(p))
			}
		}
		if len(authz.GoverningRights(permissions)) > 0 {
			out = append(out, name)
		}
	}
	return out, nil
}

// decidedMember adds to a member command's admission that every role that the member does not
// hold yet, and that decides or administers, was decided.
// comeBack says that the roles of the person's last sign-in apply again if the record
// names no role; a directory's own write leaves that to the directory.
func (o *Orchestrator) decidedMember(admit store.TenantMemberAdmission, roles []string, comeBack bool) store.TenantMemberAdmission {
	if !o.authority.TwoPeople {
		return admit
	}
	return func(ctx context.Context, tx pgx.Tx, tenantID, subject string) error {
		if admit != nil {
			if err := admit(ctx, tx, tenantID, subject); err != nil {
				return err
			}
		}
		held, status, exists, err := o.store.MemberAuthorityTx(ctx, tx, tenantID, subject)
		if err != nil {
			return err
		}
		restored := comeBack && exists && !namesARole(roles) && (status != "active" || namesARole(held))
		if !exists || status != "active" {
			held = nil
		}
		added := slices.DeleteFunc(slices.Clone(roles), func(role string) bool { return slices.Contains(held, role) })
		if restored {
			signIn, err := o.store.SSOSignInRolesTx(ctx, tx, tenantID, subject)
			if err != nil {
				return err
			}
			added = append(added, signIn...)
		}
		governing, err := o.governingRolesTx(ctx, tx, tenantID, added)
		if err != nil {
			return err
		}
		return requireDecided(ctx, MemberDecision(subject), governing)
	}
}

func namesARole(roles []string) bool {
	return slices.ContainsFunc(roles, func(role string) bool { return strings.TrimSpace(role) != "" })
}

// requireDecidedInvitation holds an invitation, which gives its role when it is accepted, to
// the same rule as a grant.
func (o *Orchestrator) requireDecidedInvitation(ctx context.Context, tenantID, subject, role string) error {
	if !o.authority.TwoPeople {
		return nil
	}
	return o.store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		governing, err := o.governingRolesTx(ctx, tx, tenantID, []string{role})
		if err != nil {
			return err
		}
		return requireDecided(ctx, MemberDecision(subject), governing)
	})
}

// GainedRights returns the rights to decide or administer that a role gets and did not have.
func GainedRights(before, after []string) []string {
	had := governing(before)
	return slices.DeleteFunc(governing(after), func(right string) bool { return slices.Contains(had, right) })
}

func governing(permissions []string) []string {
	typed := make([]authz.Permission, len(permissions))
	for i, p := range permissions {
		typed[i] = authz.Permission(p)
	}
	out := []string{}
	for _, right := range authz.GoverningRights(typed) {
		out = append(out, string(right))
	}
	return out
}

// RoleGain reports what a definition of a custom role would give the people who hold it:
// the rights to decide or administer that are new, how many people get them, and whether a
// group rule gives the role to people who may not have signed in yet.
func (o *Orchestrator) RoleGain(ctx context.Context, tenantID, name string, permissions []string) ([]string, int, bool, error) {
	existing, err := o.store.GetTenantCustomRole(ctx, tenantID, name)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) && !store.IsNotFound(err) {
		return nil, 0, false, err
	}
	gained := GainedRights(existing.Permissions, permissions)
	if len(gained) == 0 {
		return nil, 0, false, nil
	}
	holders, err := o.store.TenantCustomRoleReach(ctx, tenantID, name)
	if err != nil || o.authority.ByRule == nil {
		return gained, holders, false, err
	}
	byRule, err := o.authority.ByRule(ctx, tenantID, name)
	return gained, holders, byRule, err
}

func (o *Orchestrator) requireDecidedRole(ctx context.Context, tenantID string, def projections.TenantCustomRoleUpserted) error {
	if !o.authority.TwoPeople {
		return nil
	}
	gained, holders, byRule, err := o.RoleGain(ctx, tenantID, def.Name, append(slices.Clone(def.Permissions), def.AddedPermissions...))
	if err != nil || (holders == 0 && !byRule) {
		return err
	}
	return requireDecided(ctx, RoleDecision(def.Name), gained)
}
