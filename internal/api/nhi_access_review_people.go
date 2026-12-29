// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/privacy"
	"trstctl.com/trstctl/internal/store"
)

// A review of everybody: one item for each member, one for each role a member holds and one
// for each access key. A revoke decision removes the person as the button does, takes the
// role away or ends the key, and the item closes when that reads true.

const (
	reviewPersonPrefix = "member:"
	reviewRolePrefix   = "member-role:"
	reviewPage         = 200
)

// reviewSubjectOf names the person an item is about, or "" for an item about no person.
func reviewSubjectOf(item store.NHIReviewItem) string {
	if subject, ok := strings.CutPrefix(item.NHIID, reviewPersonPrefix); ok {
		return subject
	}
	if rest, ok := strings.CutPrefix(item.NHIID, reviewRolePrefix); ok {
		_, subject, _ := strings.Cut(rest, ":")
		return subject
	}
	if item.NHIKind == "access_key" {
		return strings.TrimPrefix(item.OwnerRef, reviewPersonPrefix)
	}
	return ""
}

func reviewAge(since, now time.Time) string {
	return fmt.Sprintf("%d days", int(now.Sub(since).Hours()/24))
}

// nhiReviewFromPeople lists the members, their roles and the access keys. The reviewer's own
// access is left out: somebody else reviews it.
func (a *API) nhiReviewFromPeople(ctx context.Context, tenantID, reviewer string, now time.Time) (orchestrator.NHIReviewCampaignStartRequest, error) {
	var items []orchestrator.NHIReviewItemRequest
	own := 0
	add := func(subject string, item orchestrator.NHIReviewItemRequest) {
		if reviewer != "" && authz.SameApprovalPrincipal(reviewer, subject) {
			own++
			return
		}
		items = append(items, item)
	}
	for after := ""; ; {
		members, err := a.store.ListTenantMembersPage(ctx, tenantID, after, false, reviewPage)
		if err != nil {
			return orchestrator.NHIReviewCampaignStartRequest{}, err
		}
		refs := make([]string, 0, len(members))
		for _, m := range members {
			refs = append(refs, privacy.SubjectRef(tenantID, m.Subject))
		}
		signIns, err := a.store.CredentialUsageFor(ctx, tenantID, store.CredentialUsageBrowserSession, refs)
		if err != nil {
			return orchestrator.NHIReviewCampaignStartRequest{}, err
		}
		for i, m := range members {
			lastSignIn := "no sign-in recorded"
			if use, ok := signIns[refs[i]]; ok && !use.LastUsedAt.IsZero() {
				lastSignIn = "last sign-in " + use.LastUsedAt.UTC().Format(time.DateOnly)
			}
			roles := "no roles"
			if len(m.Roles) > 0 {
				roles = "roles " + strings.Join(m.Roles, ", ")
			}
			name := firstNonEmpty(m.DisplayName, m.Subject)
			add(m.Subject, orchestrator.NHIReviewItemRequest{NHIID: reviewPersonPrefix + m.Subject, NHIKind: "person", DisplayName: name,
				Resource: "this organization", Entitlement: roles + "; " + lastSignIn, EvidenceRefs: []string{reviewPersonPrefix + m.Subject}})
			for _, role := range m.Roles {
				add(m.Subject, orchestrator.NHIReviewItemRequest{NHIID: reviewRolePrefix + role + ":" + m.Subject, NHIKind: "role",
					DisplayName: name + " as " + role, Resource: "role " + role, Entitlement: "held by " + name + "; " + lastSignIn,
					EvidenceRefs: []string{reviewPersonPrefix + m.Subject}})
			}
		}
		if len(members) < reviewPage {
			break
		}
		after = members[len(members)-1].Subject
	}
	for after := store.ZeroUUID; ; {
		keys, err := a.store.ListAPITokensPage(ctx, tenantID, after, "", false, reviewPage)
		if err != nil {
			return orchestrator.NHIReviewCampaignStartRequest{}, err
		}
		ids := make([]string, 0, len(keys))
		for _, key := range keys {
			ids = append(ids, key.ID)
		}
		uses, err := a.store.CredentialUsageFor(ctx, tenantID, store.CredentialUsageAPIToken, ids)
		if err != nil {
			return orchestrator.NHIReviewCampaignStartRequest{}, err
		}
		for _, key := range keys {
			if key.ExpiresAt != nil && !now.Before(*key.ExpiresAt) {
				continue
			}
			lastUse := "never used"
			if use, ok := uses[key.ID]; ok && !use.LastUsedAt.IsZero() {
				lastUse = "last used " + use.LastUsedAt.UTC().Format(time.DateOnly)
			}
			add(key.Subject, orchestrator.NHIReviewItemRequest{NHIID: "token:" + key.ID, NHIKind: "access_key",
				DisplayName: "access key of " + key.Subject, OwnerRef: reviewPersonPrefix + key.Subject, Resource: "access key " + key.ID,
				Entitlement:  fmt.Sprintf("scopes %s; %s old; %s", strings.Join(key.Scopes, ", "), reviewAge(key.CreatedAt, now), lastUse),
				EvidenceRefs: []string{reviewPersonPrefix + key.Subject}})
		}
		if len(keys) < reviewPage {
			break
		}
		after = keys[len(keys)-1].ID
	}
	if len(items) == 0 {
		return orchestrator.NHIReviewCampaignStartRequest{}, errStatus(422, "there is nobody and no access key for this reviewer to review")
	}
	if len(items) > orchestrator.MaxNHIReviewCampaignItems {
		return orchestrator.NHIReviewCampaignStartRequest{}, errStatus(422, fmt.Sprintf("%d people, roles and keys; a campaign holds at most %d", len(items), orchestrator.MaxNHIReviewCampaignItems))
	}
	scope := "people, roles and access keys"
	if own > 0 {
		scope += fmt.Sprintf("; %d items about the reviewer are left for another reviewer", own)
	}
	return orchestrator.NHIReviewCampaignStartRequest{Scope: scope, Items: items}, nil
}

// refuseReviewOfOneself refuses a decision on the reviewer's own access.
func (a *API) refuseReviewOfOneself(ctx context.Context, tenantID, campaignID, itemID string) error {
	principal, ok := ctx.Value(principalCtxKey).(authz.Principal)
	if !ok || a.store == nil {
		return nil
	}
	campaign, err := a.store.GetNHIReviewCampaign(ctx, tenantID, campaignID)
	if err != nil {
		return nil // the decision reports the missing campaign
	}
	for _, item := range campaign.Items {
		if subject := reviewSubjectOf(item); item.ItemID == itemID && subject != "" {
			own, err := a.ownRequest(ctx, tenantID, subject, principal.Subject)
			if err != nil {
				return err
			}
			if own {
				return errStatus(403, "this item is about your own access, so somebody else decides it")
			}
		}
	}
	return nil
}

// removeReviewedPerson offboards a person as the button does, with the reviewer's authority.
func (a *API) removeReviewedPerson(ctx context.Context, tenantID, subject, reason, key string) (string, string) {
	principal, ok := reviewRevocationPrincipal(ctx)
	if !ok || !principal.Can(authz.AccessWrite, authz.Scope{TenantID: tenantID}) || a.orch == nil {
		return store.NHIReviewRevocationManual, "removing a person needs the reviewer's access:write authority; remove them under People and roles, and the item closes when they are gone"
	}
	if _, _, err := a.orch.OffboardTenantMemberWithAdmission(ctx, tenantID, subject, reason, a.memberAdmission(principal, nil, true)); err != nil {
		return store.NHIReviewRevocationFailed, "the person's removal was refused: " + err.Error()
	}
	if ender, ok := a.pam.(MemberAccessEnder); ok {
		if _, err := ender.EndMemberAccess(ctx, tenantID, subject, principal.Subject, reason, key); err != nil {
			return store.NHIReviewRevocationFailed, "the person is removed, and ending their open access failed: " + err.Error()
		}
	}
	return store.NHIReviewRevocationRequested, "person removed: sessions ended, access keys revoked, no roles; the item closes when they read removed"
}

// removeReviewedRole takes one role from a member, with the reviewer's authority.
func (a *API) removeReviewedRole(ctx context.Context, tenantID, role, subject string) (string, string) {
	principal, ok := reviewRevocationPrincipal(ctx)
	if !ok || a.orch == nil {
		return store.NHIReviewRevocationManual, "a role is taken away with its reviewer's authority, which this pass does not carry; change it under People and roles"
	}
	member, err := a.store.GetTenantMember(ctx, tenantID, subject)
	if err != nil {
		return store.NHIReviewRevocationFailed, "the member could not be read: " + err.Error()
	}
	member.Roles = slices.DeleteFunc(slices.Clone(member.Roles), func(r string) bool { return r == role })
	if !namesRole(member.Roles) {
		may, err := a.signInRolesMayApply(ctx, tenantID, subject)
		if err != nil {
			return store.NHIReviewRevocationFailed, "the person's sign-in could not be read: " + err.Error()
		}
		if may {
			return store.NHIReviewRevocationManual, role + " is the only role in the member record. Without one, the roles of their sign-in apply, " +
				"which can give more, so nothing was changed: an administrator of the identity provider changes their groups, or remove the person under People and roles"
		}
	}
	if reason, err := a.roleAssignmentRefusal(ctx, tenantID, principal, subject, member.Roles); err != nil || reason != "" {
		return store.NHIReviewRevocationManual, "you cannot change this member's roles: " + reason
	}
	if _, err := a.orch.UpsertTenantMemberWithAdmission(ctx, tenantID, member, a.memberAdmission(principal, member.Roles, false)); err != nil {
		return store.NHIReviewRevocationFailed, "the role's removal was refused: " + err.Error()
	}
	return store.NHIReviewRevocationRequested, "role " + role + " removed; the item closes when the member no longer holds it"
}

// reviewedMemberState reads whether the person, or the role on the person, is gone.
func (a *API) reviewedMemberState(ctx context.Context, tenantID, role, subject string) (string, string, error) {
	member, err := a.store.GetTenantMember(ctx, tenantID, subject)
	if store.IsNotFound(err) {
		return nhiReviewTargetRevoked, "the member record is gone", nil
	}
	if err != nil {
		return "", "", err
	}
	if member.Status != "active" {
		return nhiReviewTargetRevoked, "the person is removed", nil
	}
	if role != "" && !slices.Contains(member.Roles, role) {
		return nhiReviewTargetRevoked, "the member no longer holds the role " + role, nil
	}
	return "", "", nil
}
