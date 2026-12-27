// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/store"
)

// One approval covers one exact set of certificates or identities that a
// single command revokes. The set, the reason and the state of each member are
// part of what the reviewers approve.
const (
	RevocationSetApprovalKind       = "revocation_set"
	RevocationSetActionCertificates = "revoke_certificates"
	// RevocationSetActionCACertificates is the approval of a set that holds a CA
	// certificate signed for a key held outside trstctl. Everything below such a
	// certificate stops validating with it, so the people who decide a CA's own
	// work decide it.
	RevocationSetActionCACertificates = "revoke_ca_certificates"
	RevocationSetActionIdentities     = "revoke_identities"

	// EventIdentityRevocationBatchAuthorized records that the approval of a set of
	// identities was used. The identities' own transitions follow it.
	EventIdentityRevocationBatchAuthorized = "identity.revocation.batch.authorized"

	// RevocationSetActionHandOver is the approval of a set of sites that are handed
	// over together. It ends their care as a revocation of the set would.
	RevocationSetActionHandOver = "hand_over_identities"

	// EventIdentityHandOverBatchAuthorized records that the approval of a set of
	// sites to hand over was used. The identities' own transitions follow it.
	EventIdentityHandOverBatchAuthorized = "identity.hand_over.batch.authorized"

	revocationSetMemberPrefix = "member:"
	revocationSetDigestPrefix = "set-sha256:"
)

// IdentityRevocationBatchAuthorized is the receipt that spends the approval of
// an identity set. It names no member: the approval's evidence does.
type IdentityRevocationBatchAuthorized struct {
	RequestBinding string                     `json:"request_binding"`
	Reason         string                     `json:"reason"`
	Approval       store.OperationApprovalUse `json:"approval"`
}

// RevocationSetMember is one member of an approved set and the state the
// reviewers saw: a certificate's fingerprint, or an identity's status and version.
type RevocationSetMember struct {
	ID    string
	State string
}

// RevocationSetBinding is what an approval of a set binds: the ID of the set
// (the digest of its sorted member IDs, so a changed set is another resource)
// and the evidence that names each member's state. The same function builds the
// request and checks the approval at its use, so the two cannot disagree.
func RevocationSetBinding(action string, members []RevocationSetMember) (resourceID string, refs []string) {
	sorted := append([]RevocationSetMember(nil), members...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].ID < sorted[j].ID })
	ids := make([]string, 0, len(sorted))
	refs = make([]string, 0, len(sorted)+1)
	var states strings.Builder
	for _, member := range sorted {
		ids = append(ids, member.ID)
		line := member.ID + ":" + member.State
		refs = append(refs, revocationSetMemberPrefix+line)
		states.WriteString(line + "\n")
	}
	resourceID = revocationSetKindWord(action) + ":" + crypto.SHA256Hex([]byte(strings.Join(ids, "\n")))
	refs = append(refs, revocationSetDigestPrefix+crypto.SHA256Hex([]byte(action+"\n"+states.String())))
	return resourceID, refs
}

func revocationSetKindWord(action string) string {
	if action == RevocationSetActionIdentities || action == RevocationSetActionHandOver {
		return "identities"
	}
	return "certificates"
}

// ValidateRevocationSetUse checks that an approval was given for exactly this
// set, in this state, for this reason. Display lines and the digest of the
// idempotency key may differ; the members may not.
func ValidateRevocationSetUse(use store.OperationApprovalUse, action, reason string, members []RevocationSetMember) error {
	resourceID, refs := RevocationSetBinding(action, members)
	if use.ResourceKind != RevocationSetApprovalKind || use.Action != action ||
		use.ResourceID != resourceID || use.Reason != reason {
		return store.ErrApprovalDrifted
	}
	var bound []string
	for _, ref := range use.EvidenceRefs {
		if strings.HasPrefix(ref, revocationSetMemberPrefix) || strings.HasPrefix(ref, revocationSetDigestPrefix) {
			bound = append(bound, ref)
		}
	}
	sort.Strings(bound)
	wanted := append([]string(nil), refs...)
	sort.Strings(wanted)
	if len(bound) != len(wanted) {
		return store.ErrApprovalDrifted
	}
	for i := range wanted {
		if bound[i] != wanted[i] {
			return store.ErrApprovalDrifted
		}
	}
	return nil
}

// RevocationSetMembersUnchanged reports whether each of these members is still in
// the state that the approval names.
func RevocationSetMembersUnchanged(use store.OperationApprovalUse, members []RevocationSetMember) bool {
	for _, member := range members {
		if !slices.Contains(use.EvidenceRefs, revocationSetMemberPrefix+member.ID+":"+member.State) {
			return false
		}
	}
	return true
}

// consumeRevocationSetApproval spends the approval of a set in the projector's
// transaction after checking that it was given for a revocation set.
func (p *Projector) consumeRevocationSetApproval(ctx context.Context, tx pgx.Tx, event events.Event, use store.OperationApprovalUse, action string) error {
	if use.ResourceKind != RevocationSetApprovalKind || use.Action != action || use.RequestID == "" || use.IntentDigest == "" {
		return fmt.Errorf("projections: %s carries an approval for another action", event.Type)
	}
	return p.store.ConsumeOperationApprovalTx(ctx, tx, event.TenantID, use, RevocationSetApprovalEventID(event.TenantID, event.ID), event.Time)
}

// RevocationSetApprovalEventID is the UUID under which the event that spends an
// approval is recorded on it: the approval's consumed_event_id holds UUIDs only,
// and the event of a certificate batch has a longer ID.
func RevocationSetApprovalEventID(tenantID, eventID string) string {
	return uuid.NewSHA1(uuid.NameSpaceOID, []byte("revocation-set-approval\x00"+tenantID+"\x00"+eventID)).String()
}

func (p *Projector) applyIdentityRevocationBatchAuthorizedTx(ctx context.Context, tx pgx.Tx, event events.Event) error {
	var payload IdentityRevocationBatchAuthorized
	if err := decode(event, &payload); err != nil {
		return err
	}
	if len(payload.RequestBinding) != 64 || strings.TrimSpace(payload.Reason) == "" {
		return errors.New("projections: identity revocation authorization is incomplete")
	}
	return p.consumeRevocationSetApproval(ctx, tx, event, payload.Approval, RevocationSetActionIdentities)
}

func (p *Projector) applyIdentityHandOverBatchAuthorizedTx(ctx context.Context, tx pgx.Tx, event events.Event) error {
	var payload IdentityRevocationBatchAuthorized
	if err := decode(event, &payload); err != nil {
		return err
	}
	if len(payload.RequestBinding) != 64 || strings.TrimSpace(payload.Reason) == "" {
		return errors.New("projections: hand-over authorization is incomplete")
	}
	return p.consumeRevocationSetApproval(ctx, tx, event, payload.Approval, RevocationSetActionHandOver)
}
