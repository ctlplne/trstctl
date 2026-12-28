// SPDX-License-Identifier: LicenseRef-trstctl-EE

package accessreviews

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/privacy"
	"trstctl.com/trstctl/internal/store"
)

var idSpace = uuid.MustParse("5c0f6d0e-9a4b-4f3d-9a57-1f0a2d6a9b11")

// collection gathers the rows of one round.
type collection struct {
	*directory
	ctx      context.Context
	scope    Scope
	now      time.Time
	items    []Item
	problems []string
	// people in scope, and the owner record that put each there.
	people   map[string]string
	projects []projectAccess
	signIns  map[string]time.Time
}

type projectAccess struct {
	project store.SecretProject
	members []store.SecretProjectMember
}

func (c *collection) wants(kind string) bool {
	return len(c.scope.Kinds) == 0 || slices.Contains(c.scope.Kinds, kind)
}

// inRecord reports whether an owner record belongs to the department or application.
func (c *collection) inRecord(o store.Owner) bool {
	switch c.scope.Type {
	case ScopeDepartment:
		return strings.EqualFold(o.BusinessUnit, c.scope.Value)
	case ScopeApplication:
		return strings.EqualFold(o.ApplicationID, c.scope.Value)
	}
	return c.scope.Type == ScopeOrganization
}

func (c *collection) inOwner(id string) bool {
	if c.scope.Type == ScopeOrganization {
		return true
	}
	o, ok := c.owner(id)
	return ok && c.inRecord(o)
}

func (c *collection) admin(subject string) (bool, error) {
	for _, perm := range []authz.Permission{authz.AccessWrite, authz.AccessRoleAssign} {
		may, err := c.holds(c.ctx, subject, perm)
		if err != nil || may {
			return may, err
		}
	}
	return false, nil
}

func (c *collection) loadProjects() error {
	projects, more, err := c.s.Store.ListSecretProjectsBounded(c.ctx, c.tenant)
	if err != nil {
		return err
	}
	if more {
		c.problems = append(c.problems, fmt.Sprintf("Only the first %d secrets projects are listed. Review by department or application to reach the others.", len(projects)))
	}
	for _, p := range projects {
		_, _, members, err := c.s.Store.GetSecretProject(c.ctx, c.tenant, p.Slug)
		if err != nil {
			return err
		}
		c.projects = append(c.projects, projectAccess{p, members})
	}
	return nil
}

// loadPeople decides which members the scope is about.
func (c *collection) loadPeople() error {
	c.people = map[string]string{}
	switch c.scope.Type {
	case ScopeOrganization, ScopeAdministrators:
		for _, subject := range c.order {
			if c.scope.Type == ScopeAdministrators {
				admin, err := c.admin(subject)
				if err != nil {
					return err
				}
				if !admin {
					continue
				}
			}
			record, _ := c.own(subject)
			c.people[subject] = record.ID
		}
	default:
		for _, o := range c.owners {
			if !c.inRecord(o) {
				continue
			}
			for _, subject := range c.names(o) {
				if _, ok := c.people[subject]; !ok {
					c.people[subject] = o.ID
				}
			}
		}
		for _, p := range c.projects {
			if !c.inOwner(p.project.OwnerID) {
				continue
			}
			for _, m := range p.members {
				if _, ok := c.people[m.Subject]; !ok {
					c.people[m.Subject] = p.project.OwnerID
				}
			}
		}
	}
	for subject := range c.people {
		if !c.active(subject) {
			delete(c.people, subject)
		}
	}
	return nil
}

func (c *collection) add(it Item) {
	if it.Concerned == nil {
		it.Concerned = []string{}
	}
	c.items = append(c.items, it)
}

func day(t time.Time) string { return t.UTC().Format(time.DateOnly) }

func (c *collection) signIn(subject string) (*time.Time, string) {
	if at, ok := c.signIns[subject]; ok {
		return &at, "last sign-in " + day(at)
	}
	return nil, "no sign-in recorded"
}

func (c *collection) members() error {
	refs := make([]string, 0, len(c.people))
	bySubject := map[string]string{}
	for subject := range c.people {
		ref := privacy.SubjectRef(c.tenant, subject)
		refs, bySubject[ref] = append(refs, ref), subject
	}
	uses, err := c.s.Store.CredentialUsageFor(c.ctx, c.tenant, store.CredentialUsageBrowserSession, refs)
	if err != nil {
		return err
	}
	c.signIns = map[string]time.Time{}
	for ref, use := range uses {
		if !use.LastUsedAt.IsZero() {
			c.signIns[bySubject[ref]] = use.LastUsedAt
		}
	}
	for _, subject := range c.order {
		record, ok := c.people[subject]
		if !ok {
			continue
		}
		m := c.directory.members[subject]
		name := firstNonEmpty(m.DisplayName, subject)
		admin, err := c.admin(subject)
		if err != nil {
			return err
		}
		risk := "low"
		if admin {
			risk = "high"
		}
		used, lastUse := c.signIn(subject)
		since := m.CreatedAt
		if c.wants(KindPerson) {
			c.add(Item{Ref: "member:" + subject, Kind: KindPerson, Holder: subject, Concerned: []string{subject}, Name: name,
				Resource: "this organization", Entitlement: "member, roles: " + firstNonEmpty(strings.Join(m.Roles, ", "), "none"),
				Risk: risk, Facts: []string{lastUse, "member since " + day(since)}, LastUsedAt: used, Since: &since, OwnerRecord: record})
		}
		if !c.wants(KindRole) {
			continue
		}
		for _, role := range m.Roles {
			powerful, err := c.roleRisk(role)
			if err != nil {
				return err
			}
			if c.scope.Type == ScopeAdministrators && powerful != "high" {
				continue
			}
			c.add(Item{Ref: "member-role:" + role + ":" + subject, Kind: KindRole, Holder: subject, Concerned: []string{subject},
				Name: name + " as " + role, Resource: "role " + role, Entitlement: "holds the role " + role, Risk: powerful,
				Facts: []string{lastUse, "member since " + day(since)}, LastUsedAt: used, Since: &since, OwnerRecord: record})
		}
	}
	return nil
}

func (c *collection) roleRisk(role string) (string, error) {
	for _, perm := range []authz.Permission{authz.AccessWrite, authz.AccessRoleAssign} {
		names, err := c.s.api.MemberRights(c.ctx, c.tenant, []string{role}, perm)
		if err != nil || len(names) > 0 {
			return "high", err
		}
	}
	return "low", nil
}

func (c *collection) keys() error {
	if !c.wants(KindKey) {
		return nil
	}
	for after := store.ZeroUUID; ; {
		keys, err := c.s.Store.ListAPITokensPage(c.ctx, c.tenant, after, "", false, 200)
		if err != nil {
			return err
		}
		ids := make([]string, 0, len(keys))
		for _, k := range keys {
			ids = append(ids, k.ID)
		}
		uses, err := c.s.Store.CredentialUsageFor(c.ctx, c.tenant, store.CredentialUsageAPIToken, ids)
		if err != nil {
			return err
		}
		for _, k := range keys {
			record, inScope := c.people[k.Subject]
			if k.RevokedAt != nil || (k.ExpiresAt != nil && !c.now.Before(*k.ExpiresAt)) || (!inScope && c.scope.Type != ScopeOrganization) {
				continue
			}
			lastUse, risk := "never used", "medium"
			var used *time.Time
			if use, ok := uses[k.ID]; ok && !use.LastUsedAt.IsZero() {
				at := use.LastUsedAt
				used, lastUse = &at, "last used "+day(at)
				if c.now.Sub(at) < 90*24*time.Hour {
					risk = "low"
				}
			}
			if slices.Contains(k.Scopes, string(authz.Wildcard)) || slices.Contains(k.Scopes, string(authz.AccessWrite)) {
				risk = "high"
			}
			concerned := []string{k.Subject}
			if k.MintedBy != "" && k.MintedBy != k.Subject {
				concerned = append(concerned, k.MintedBy)
			}
			ends := "does not expire"
			if k.ExpiresAt != nil {
				ends = "expires " + day(*k.ExpiresAt)
			}
			created := k.CreatedAt
			c.add(Item{Ref: "token:" + k.ID, Kind: KindKey, Holder: k.Subject, Concerned: concerned, Name: "access key of " + k.Subject,
				Resource: "access key " + k.ID, Entitlement: "scopes " + strings.Join(k.Scopes, ", "), Risk: risk,
				Facts: []string{lastUse, "made " + day(created), ends}, LastUsedAt: used, Since: &created, OwnerRecord: record})
		}
		if len(keys) < 200 {
			return nil
		}
		after = keys[len(keys)-1].ID
	}
}

func (c *collection) machines() error {
	if !c.wants(KindMachine) || c.scope.Type == ScopeAdministrators {
		return nil
	}
	for after := store.ZeroUUID; ; {
		page, err := c.s.Store.ListIdentitiesPage(c.ctx, c.tenant, after, 200)
		if err != nil {
			return err
		}
		for _, id := range page {
			if id.Status == "revoked" || id.Status == "retired" || !c.inOwner(id.OwnerID) {
				continue
			}
			facts, risk := []string{"state " + id.Status, "since " + day(id.CreatedAt)}, "low"
			if id.NotAfter != nil {
				facts = append(facts, "certificate ends "+day(*id.NotAfter))
			}
			owner, ok := c.owner(id.OwnerID)
			if !ok {
				risk, facts = "medium", append(facts, "no owner record")
			} else if strings.HasPrefix(strings.ToLower(owner.Environment), "prod") {
				risk = "medium"
			}
			created := id.CreatedAt
			c.add(Item{Ref: "id:" + id.ID, Kind: KindMachine, Name: id.Name, Resource: firstNonEmpty(owner.ApplicationID, "machine access"),
				Entitlement: string(id.Kind) + " identity", Risk: risk, Facts: facts, Since: &created, OwnerRecord: id.OwnerID})
		}
		if len(page) < 200 {
			return nil
		}
		after = page[len(page)-1].ID
	}
}

// accounts lists the brokered accounts. Who used one in the last 90 days is
// concerned by it, so they do not review it.
func (c *collection) accounts() error {
	if !c.wants(KindPrivileged) || c.scope.Type == ScopeAdministrators {
		return nil
	}
	targets, err := c.s.Store.ListPAMTargets(c.ctx, c.tenant)
	if err != nil {
		return err
	}
	assignments, err := c.s.Store.ListOwnershipAssignments(c.ctx, c.tenant)
	if err != nil {
		return err
	}
	used, err := c.s.Store.ListPAMAccountUsers(c.ctx, c.tenant, c.now.Add(-90*24*time.Hour), c.now.Add(time.Second))
	if err != nil {
		return err
	}
	for _, t := range targets {
		if !t.Enabled {
			continue
		}
		record := ""
		for _, a := range assignments {
			if a.InventoryID == "pam-account:"+t.TargetType+"/"+t.ID {
				record = a.OwnerID
			}
		}
		if record == "" {
			if own, ok := c.own(t.RegisteredBy); ok {
				record = own.ID
			}
		}
		if _, registrar := c.people[t.RegisteredBy]; c.scope.Type != ScopeOrganization && !c.inOwner(record) && !registrar {
			continue
		}
		var users []string
		var last *time.Time
		// The newest first, so the first is when and by whom it was used last.
		for _, u := range used {
			if u.TargetType != t.TargetType || u.TargetID != t.ID {
				continue
			}
			users = append(users, u.Who)
			if last == nil {
				at := u.LastStarted
				last = &at
			}
		}
		lastUse := "no session in the last 90 days"
		if last != nil {
			named := users
			if len(named) > namedRows {
				named = append(slices.Clone(users[:namedRows]), fmt.Sprintf("%d more", len(users)-namedRows))
			}
			lastUse = fmt.Sprintf("last session %s; used by %s", day(*last), strings.Join(named, ", "))
		}
		registered := t.RegisteredAt
		c.add(Item{Ref: "pam-account:" + t.TargetType + "/" + t.ID, Kind: KindPrivileged, Concerned: users, Name: t.ID,
			Resource: t.TargetType + " " + firstNonEmpty(t.Host, t.ID), Entitlement: "brokered account", Risk: "high",
			Facts: []string{lastUse, "registered " + day(registered) + " by " + t.RegisteredBy}, LastUsedAt: last, Since: &registered, OwnerRecord: record})
	}
	return nil
}

func (c *collection) projectMembers() error {
	if !c.wants(KindProject) {
		return nil
	}
	for _, p := range c.projects {
		for _, m := range p.members {
			admin := m.Role == store.SecretProjectRoleAdmin
			if m.Offboarded || (c.scope.Type == ScopeAdministrators && !admin) ||
				(c.scope.Type != ScopeAdministrators && !c.inOwner(p.project.OwnerID)) {
				continue
			}
			risk := "low"
			if admin {
				risk = "high"
			} else if m.Role == store.SecretProjectRoleDeveloper {
				risk = "medium"
			}
			used, lastUse := c.signIn(m.Subject)
			granted := m.GrantedAt
			c.add(Item{Ref: "secret-member:" + p.project.Slug + ":" + m.Subject, Kind: KindProject, Holder: m.Subject, Concerned: []string{m.Subject},
				Name: firstNonEmpty(c.directory.members[m.Subject].DisplayName, m.Subject) + " in " + p.project.Name, Resource: "secrets project " + p.project.Slug,
				Entitlement: m.Role + " of " + firstNonEmpty(strings.Join(m.Environments, ", "), "every environment"), Risk: risk,
				Facts: []string{lastUse, "granted " + day(granted) + " by " + m.GrantedBy}, LastUsedAt: used, Since: &granted, OwnerRecord: p.project.OwnerID})
		}
	}
	return nil
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

// collect lists the access of the scope as it is now, compares it with the round
// before and gives every row a reviewer.
func (s *Service) collect(ctx context.Context, tenantID, roundID string, campaign Campaign, previousRound string) ([]Item, []string, error) {
	d, err := s.directory(ctx, tenantID)
	if err != nil {
		return nil, nil, err
	}
	c := &collection{directory: d, ctx: ctx, scope: campaign.Definition.Scope, now: s.now()}
	for _, step := range []func() error{c.loadProjects, c.loadPeople, c.members, c.keys, c.machines, c.accounts, c.projectMembers} {
		if err := step(); err != nil {
			return nil, nil, err
		}
	}
	if len(c.items) > maxItems {
		return nil, nil, refuse("This scope holds %d rows and a round holds at most %d. Review by department or application, or by kind of access.", len(c.items), maxItems)
	}
	before := map[string]Row{}
	if previousRound != "" {
		rows, err := s.rows(ctx, tenantID, previousRound)
		if err != nil {
			return nil, nil, err
		}
		for _, r := range rows {
			before[r.Ref] = r
		}
	}
	exceptions, err := s.exceptions(ctx, tenantID)
	if err != nil {
		return nil, nil, err
	}
	load, unassigned := map[string]int{}, 0
	for i := range c.items {
		it := &c.items[i]
		it.ID = uuid.NewSHA1(idSpace, []byte(roundID+"\x00"+it.Ref)).String()
		it.Change = changeNew
		if last, ok := before[it.Ref]; ok {
			it.Change, it.Previous = changeSeen, firstNonEmpty(last.Decision, "not decided")
			switch {
			case last.Withdrawal == WithdrawalProven:
				it.Change = changeReturned
			case last.Withdrawal != "":
				it.Change = changeStillOpen
			}
			if last.Reason != "" {
				it.Previous += ": " + last.Reason
			}
		}
		for _, x := range exceptions {
			if x.Ref == it.Ref && x.EndedAt == nil {
				it.Facts = append(it.Facts, "exception until "+day(x.EndsAt)+": "+x.Reason)
			}
		}
		if err := c.assign(ctx, campaign.Definition.Reviewers, it, load); err != nil {
			return nil, nil, err
		}
		if it.Reviewer == "" {
			unassigned++
		}
	}
	if unassigned > 0 {
		c.problems = append(c.problems, fmt.Sprintf("%d rows have no independent reviewer. An administrator gives them to one, or adds a reviewer rule.", unassigned))
	}
	if len(c.items) == 0 {
		c.problems = append(c.problems, "This scope holds no access. Check the department or application name against the owner records.")
	}
	return c.items, c.problems, nil
}
