// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"context"
	"errors"
	"slices"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/store"
)

// EventSSHKRLAdoptionAuthorized records who allowed one predecessor SSH KRL to
// be adopted (C0463). An adopted revocation is permanent, so one person may
// not adopt alone while a second admin exists: the adoption then carries a
// second admin's single-use approval, consumed with this event. A tenant with
// one admin adopts on that operator's typed confirmation, flagged here.
const EventSSHKRLAdoptionAuthorized = "ssh.krl.adoption.authorized"

// SSH KRL adoption approval identity: what a reviewer approves.
const (
	SSHKRLAdoptionApprovalKind   = "ssh_krl_adoption"
	SSHKRLAdoptionApprovalAction = "adopt"
)

// SSHKRLAdoptionResourceID names the adoption of one exact predecessor list.
func SSHKRLAdoptionResourceID(adoptionID string) string { return "ssh-krl-adoption:" + adoptionID }

// SSHKRLAdoptionAuthorized is the authorization of one adoption.
type SSHKRLAdoptionAuthorized struct {
	ID string `json:"id"`
	// AdoptionID is the SHA-256 of the predecessor KRL, in hex.
	AdoptionID         string `json:"adoption_id"`
	PredecessorVersion uint64 `json:"predecessor_version"`
	RequestedBy        string `json:"requested_by"`
	// Admins is how many admin members the tenant had when this was decided.
	Admins int `json:"admins"`
	// SoleOperator marks an adoption one operator made alone, on a typed
	// confirmation, because no second admin existed to approve it.
	SoleOperator bool                        `json:"sole_operator"`
	Approval     *store.OperationApprovalUse `json:"approval,omitempty"`
}

// ValidateSSHKRLAdoptionAuthorized checks that the authorization is exactly
// one of the two allowed forms.
func ValidateSSHKRLAdoptionAuthorized(p SSHKRLAdoptionAuthorized) error {
	if !canonicalUUID(p.ID) || !optionalSHA256Hex(p.AdoptionID) || p.AdoptionID == "" || p.RequestedBy == "" || p.Admins < 0 {
		return errors.New("SSH KRL adoption authorization needs an ID, the adopted list's SHA-256 and its requester")
	}
	if p.SoleOperator {
		if p.Approval != nil || p.Admins > 1 {
			return errors.New("a sole-operator SSH KRL adoption carries no approval and needs a tenant with at most one admin")
		}
		return nil
	}
	a := p.Approval
	if a == nil || a.ResourceKind != SSHKRLAdoptionApprovalKind || a.ResourceID != SSHKRLAdoptionResourceID(p.AdoptionID) ||
		a.Action != SSHKRLAdoptionApprovalAction || a.TargetVersion != 1 || a.RequiredApprovals < 1 ||
		!canonicalUUID(a.RequestID) || a.Requester != p.RequestedBy || !slices.Contains(a.EvidenceRefs, p.AdoptionID) {
		return errors.New("SSH KRL adoption needs a second admin's exact single-use approval of this list")
	}
	return nil
}

func (p *Projector) applySSHKRLAdoptionTx(ctx context.Context, tx pgx.Tx, e events.Event) (bool, error) {
	if e.Type != EventSSHKRLAdoptionAuthorized {
		return false, nil
	}
	var authorized SSHKRLAdoptionAuthorized
	if err := decode(e, &authorized); err != nil {
		return true, err
	}
	if err := ValidateSSHKRLAdoptionAuthorized(authorized); err != nil {
		return true, err
	}
	if e.ID != authorized.ID {
		return true, errors.New("SSH KRL adoption authorization source ID differs")
	}
	if authorized.Approval == nil {
		return true, nil
	}
	if err := validateApprovalActor(e, authorized.Approval.Requester); err != nil {
		return true, err
	}
	return true, p.store.ConsumeOperationApprovalTx(ctx, tx, e.TenantID, *authorized.Approval, e.ID, e.Time)
}

// The requester and the reviewer's text can be erased without changing which
// list was adopted or that it was approved.
func addSSHKRLAdoptionPrivacyPolicies(policies map[privacyEventPolicyKey]events.PrivacyEventPolicy) {
	opaque := events.PrivacyFieldOpaqueExact
	clear := events.PrivacyFieldFreeTextClear
	exact := events.PrivacyFieldIdentityExact
	policies[privacyEventPolicyKey{EventSSHKRLAdoptionAuthorized, 1}] = privacyRules(
		privacyRule("/id", opaque), privacyRule("/adoption_id", opaque),
		privacyRule("/predecessor_version", opaque), privacyRule("/requested_by", exact),
		privacyRule("/admins", opaque), privacyRule("/sole_operator", opaque),
		privacyRule("/approval/request_id", opaque), privacyRule("/approval/intent_digest", opaque),
		privacyRule("/approval/requester", exact), privacyRule("/approval/resource_kind", opaque),
		privacyRule("/approval/resource_id", opaque), privacyRule("/approval/action", opaque),
		privacyRule("/approval/from_state", opaque), privacyRule("/approval/to_state", opaque),
		privacyRule("/approval/target_version", opaque), privacyRule("/approval/required_approvals", opaque),
		privacyRule("/approval/reason", clear), privacyRule("/approval/evidence_refs", opaque),
		privacyRule("/approval/issuance", opaque),
	)
}

func addSSHKRLAdoptionPrivacyShapes(shapes map[privacyEventPolicyKey]events.PrivacyPayloadShape) {
	shapes[privacyEventPolicyKey{EventSSHKRLAdoptionAuthorized, 1}] = privacyPayloadShape[SSHKRLAdoptionAuthorized]()
}
