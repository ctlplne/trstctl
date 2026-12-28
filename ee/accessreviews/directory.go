// SPDX-License-Identifier: LicenseRef-trstctl-EE

package accessreviews

import (
	"context"
	"slices"
	"strings"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/store"
)

// directory is the members and owner records of one organization, read once for
// one operation, so that every rule is applied to the same moment.
type directory struct {
	s       *Service
	tenant  string
	members map[string]store.TenantMember
	order   []string
	byEmail map[string][]string
	owners  []store.Owner
	rights  map[string]bool
	same    map[[2]string]bool
}

func (s *Service) directory(ctx context.Context, tenantID string) (*directory, error) {
	d := &directory{s: s, tenant: tenantID, members: map[string]store.TenantMember{}, byEmail: map[string][]string{},
		rights: map[string]bool{}, same: map[[2]string]bool{}}
	for after := ""; ; {
		page, err := s.Store.ListTenantMembersPage(ctx, tenantID, after, true, 200)
		if err != nil {
			return nil, err
		}
		for _, m := range page {
			d.members[m.Subject] = m
			d.order = append(d.order, m.Subject)
			if email := strings.ToLower(strings.TrimSpace(m.Email)); email != "" {
				d.byEmail[email] = append(d.byEmail[email], m.Subject)
			}
		}
		if len(page) < 200 {
			break
		}
		after = page[len(page)-1].Subject
	}
	for after := store.ZeroUUID; ; {
		page, err := s.Store.ListOwnersPage(ctx, tenantID, after, 200)
		if err != nil {
			return nil, err
		}
		d.owners = append(d.owners, page...)
		if len(page) < 200 {
			break
		}
		after = page[len(page)-1].ID
	}
	return d, nil
}

// person finds the member that a name in an owner record means: an account name
// or the one account with that mail address.
func (d *directory) person(name string) (string, bool) {
	name = strings.TrimSpace(name)
	if _, ok := d.members[name]; ok {
		return name, true
	}
	if found := d.byEmail[strings.ToLower(name)]; len(found) > 0 {
		return found[0], true
	}
	return "", false
}

// names are the members that an owner record names, the person who answers first.
func (d *directory) names(o store.Owner) []string {
	var out []string
	chain, err := store.OwnerEscalationChain(o.EscalationChain)
	if err != nil {
		chain = nil
	}
	if o.Kind == store.OwnerUser {
		chain = append([]string{o.Email}, chain...)
	}
	for _, name := range chain {
		if subject, ok := d.person(name); ok && !slices.Contains(out, subject) {
			out = append(out, subject)
		}
	}
	return out
}

// own is the owner record that is about this person: a record of one person with
// their mail address or account name.
func (d *directory) own(subject string) (store.Owner, bool) {
	for _, o := range d.owners {
		if o.Kind != store.OwnerUser {
			continue
		}
		if found, ok := d.person(o.Email); ok && found == subject {
			return o, true
		}
	}
	return store.Owner{}, false
}

func (d *directory) owner(id string) (store.Owner, bool) {
	for _, o := range d.owners {
		if o.ID == id {
			return o, true
		}
	}
	return store.Owner{}, false
}

func (d *directory) active(subject string) bool { return d.members[subject].Status == "active" }

// holds reports whether the member's roles give perm now.
func (d *directory) holds(ctx context.Context, subject string, perm authz.Permission) (bool, error) {
	key := subject + "\x00" + string(perm)
	if v, ok := d.rights[key]; ok {
		return v, nil
	}
	names, err := d.s.api.MemberRights(ctx, d.tenant, d.members[subject].Roles, perm)
	if err != nil {
		return false, err
	}
	d.rights[key] = len(names) > 0
	return len(names) > 0, nil
}

// samePerson reports whether two account names are one person as far as the
// records show: the same name, two member accounts with one mail address, or a
// name that is no member and holds a key that the other one made. A key made on
// the host names no maker and says nothing about anybody.
func (d *directory) samePerson(ctx context.Context, a, b string) (bool, error) {
	if authz.SameApprovalPrincipal(a, b) {
		return true, nil
	}
	key := [2]string{a, b}
	if v, ok := d.same[key]; ok {
		return v, nil
	}
	mail := func(s string) string {
		if m, ok := d.members[s]; ok {
			return strings.ToLower(strings.TrimSpace(m.Email))
		}
		// An account name that is a mail address stands for that address.
		if strings.Contains(s, "@") {
			return strings.ToLower(s)
		}
		return ""
	}
	found := mail(a) != "" && mail(a) == mail(b)
	for _, pair := range [][2]string{{a, b}, {b, a}} {
		if _, member := d.members[pair[0]]; found || member {
			continue
		}
		keys, err := d.s.Store.ListAPITokensPage(ctx, d.tenant, store.ZeroUUID, pair[0], true, 200)
		if err != nil {
			return false, err
		}
		found = slices.ContainsFunc(keys, func(k store.APITokenRecord) bool { return authz.SameApprovalPrincipal(k.MintedBy, pair[1]) })
	}
	d.same[key] = found
	return found, nil
}

// independent reports whether reviewer is nobody that the access concerns.
func (d *directory) independent(ctx context.Context, reviewer string, concerned []string) (bool, error) {
	for _, c := range concerned {
		same, err := d.samePerson(ctx, c, reviewer)
		if err != nil || same {
			return false, err
		}
	}
	return true, nil
}

// eligible says why subject cannot review this access, or "" when they can.
func (d *directory) eligible(ctx context.Context, subject string, concerned []string) (string, error) {
	if !d.active(subject) {
		return subject + " is not an active member", nil
	}
	may, err := d.holds(ctx, subject, authz.AccessReview)
	if err != nil || !may {
		return subject + " lacks the permission " + string(authz.AccessReview), err
	}
	independent, err := d.independent(ctx, subject, concerned)
	if err != nil || !independent {
		return subject + " would be reviewing their own access", err
	}
	return "", nil
}
