// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strings"

	googleuuid "github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/approvalresource"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/oneline"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/policy"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// Where two-person control applies to a revocation of several certificates or
// identities, one approval covers the whole named set. The approval request
// says what will be revoked; the command that follows the approval spends it.

// namedMembersInReview is how many members a reviewer sees by name.
const namedMembersInReview = 5

// reviewedText bounds one name in the line that reviewers read. A scanned host wrote the
// names of the certificates that discovery found, so each stays on one line.
const reviewedText = 120

// maxApprovedIdentityRevocations bounds the evidence of one approved set of
// identities, as certificates are bounded.
const maxApprovedIdentityRevocations = projections.MaxCertificateRevocationBatch

// approvalUse is the authority an exact approval gave, as the command that
// spends it carries it.
func approvalUse(authority ApprovalAuthority) store.OperationApprovalUse {
	return store.OperationApprovalUse{
		RequestID: authority.RequestID, IntentDigest: authority.IntentDigest,
		Requester: authority.Requester, ResourceKind: authority.ResourceKind,
		ResourceID: authority.ResourceID, Action: authority.Action,
		FromState: authority.FromState, ToState: authority.ToState,
		TargetVersion: authority.TargetVersion, RequiredApprovals: authority.RequiredApprovals,
		Reason: authority.Reason, EvidenceRefs: append([]string(nil), authority.EvidenceRefs...),
		Issuance: authority.Issuance,
	}
}

// selectedUUIDs is the sorted, distinct set of IDs a request names. ok is false
// when one is no UUID or the set is empty or too large; the command itself then
// answers with its own validation error.
func selectedUUIDs(ids []string, most int) (selected []string, ok bool) {
	seen := make(map[string]bool, len(ids))
	for _, id := range ids {
		parsed, err := googleuuid.Parse(strings.TrimSpace(id))
		if err != nil {
			return nil, false
		}
		if !seen[parsed.String()] {
			seen[parsed.String()] = true
			selected = append(selected, parsed.String())
		}
	}
	sort.Strings(selected)
	return selected, len(selected) > 0 && len(selected) <= most
}

// certificateSetApproval asks for the approval of the set of certificates in
// request when two-person control applies to any member, and returns the
// authority to spend. It returns nil where no approval is needed. A refusal of
// the other checks (policy, attribute rules, authority) comes first, so nobody
// is asked to approve what cannot run.
func (a *API) certificateSetApproval(ctx context.Context, tenantID, commandKey string, principal authz.Principal, request bulkRevokeRequest) (*store.OperationApprovalUse, error) {
	selected, ok := selectedUUIDs(request.CertificateIDs, projections.MaxCertificateRevocationBatch)
	if !ok || a.orch == nil || a.store == nil {
		return nil, nil
	}
	var found []store.Certificate
	members := make([]projections.RevocationSetMember, 0, len(selected))
	for _, id := range selected {
		certificate, err := a.store.GetCertificate(ctx, tenantID, id)
		if store.IsNotFound(err) {
			members = append(members, projections.RevocationSetMember{ID: id, State: orchestrator.CertificateAbsentState})
			continue
		}
		if err != nil {
			return nil, err
		}
		found = append(found, certificate)
		members = append(members, projections.RevocationSetMember{ID: id, State: certificate.Fingerprint})
	}
	ids := make([]string, 0, len(found))
	for _, certificate := range found {
		ids = append(ids, certificate.ID)
	}
	signed, err := a.store.CASignedCertificateIDs(ctx, tenantID, ids)
	if err != nil {
		return nil, err
	}
	// Two-person control is not optional for a CA certificate: what is below it stops validating with it.
	required, action := a.gate.RequireApproval || len(signed) > 0, projections.RevocationSetActionCertificates
	if len(signed) > 0 {
		action = projections.RevocationSetActionCACertificates
	}
	for _, certificate := range found {
		if required {
			break
		}
		var err error
		if required, err = a.orch.CertificateRevocationRequiresApproval(ctx, tenantID, certificate.ID, a.gate.Profile); err != nil {
			return nil, err
		}
	}
	if !required || len(found) == 0 {
		return nil, nil
	}
	authorize := a.certificateRevocationAuthorize(tenantID, principal, true)
	for _, certificate := range found {
		if err := authorize(ctx, certificate); err != nil {
			return nil, err
		}
	}
	name, asked, err := a.certificateSetReview(ctx, tenantID, found, len(selected))
	if err != nil {
		return nil, err
	}
	if len(signed) > 0 {
		caReview, err := a.caCertificateReview(ctx, tenantID, found, signed)
		if err != nil {
			return nil, err
		}
		name += " " + caReview + "."
	}
	return a.requireSetApproval(ctx, tenantID, commandKey, principal, action, request.Reason, name, asked, members)
}

// certificateSetReview is the line reviewers read: how many certificates, the
// most widely served of them by name with serial number and issuing CA, and which endpoints
// still serve one of them. The facts beside it name every member and every endpoint.
func (a *API) certificateSetReview(ctx context.Context, tenantID string, found []store.Certificate, selected int) (string, approvalresource.Asked, error) {
	ids := make([]string, 0, len(found))
	for _, certificate := range found {
		ids = append(ids, certificate.ID)
	}
	serving, err := a.store.IdentitiesServing(ctx, tenantID, ids)
	if err != nil {
		return "", nil, err
	}
	// The names that fit are those of the certificates that most endpoints serve, so that the
	// ones whose revocation reaches furthest are not hidden behind "and 95 more".
	found = slices.Clone(found)
	sort.SliceStable(found, func(i, j int) bool { return len(serving[found[i].ID]) > len(serving[found[j].ID]) })
	named := make([]string, 0, namedMembersInReview)
	for _, certificate := range found[:min(len(found), namedMembersInReview)] {
		named = append(named, fmt.Sprintf("%s (serial %s, issued by %s)", oneline.Text(certificate.Subject, reviewedText),
			store.DisplaySerial(certificate.Serial), oneline.Text(certificate.Issuer, reviewedText)))
	}
	members := make([]string, 0, len(found))
	for _, certificate := range found {
		members = append(members, fmt.Sprintf("%s (serial %s, issued by %s)", certificate.Subject,
			store.DisplaySerial(certificate.Serial), certificate.Issuer))
	}
	var asked approvalresource.Asked
	asked.Each("certificate", members, "none")
	review := fmt.Sprintf("%d %s: %s", selected, plural(selected, "certificate"), strings.Join(named, "; "))
	if more := len(found) - len(named); more > 0 {
		review += fmt.Sprintf("; and %d more", more)
	}
	if missing := selected - len(found); missing > 0 {
		review += fmt.Sprintf("; %d %s not found", missing, plural(missing, "ID is", "IDs are"))
	}
	var endpoints []string
	for _, id := range ids {
		for _, name := range serving[id] {
			if !slices.Contains(endpoints, name) {
				endpoints = append(endpoints, name)
			}
		}
	}
	if len(endpoints) == 0 {
		return review + ". No endpoint serves one of them.", asked, nil
	}
	asked.Each("still served by", endpoints, "")
	shown := make([]string, 0, namedMembersInReview)
	for _, name := range endpoints[:min(len(endpoints), namedMembersInReview)] {
		shown = append(shown, oneline.Text(name, reviewedText))
	}
	review += ". Still served by " + strings.Join(shown, ", ")
	if more := len(endpoints) - len(shown); more > 0 {
		review += fmt.Sprintf(" and %d more", more)
	}
	return review + "; revoking does not take a certificate off an endpoint.", asked, nil
}

func plural(n int, one string, many ...string) string {
	if n == 1 {
		return one
	}
	if len(many) > 0 {
		return many[0]
	}
	return one + "s"
}

// requireSetApproval opens the approval request of a set, or reads the one that
// exists for it, and returns the authority to spend once it is approved. The
// refusal that waits for reviewers is a *gateError carrying the request.
func (a *API) requireSetApproval(ctx context.Context, tenantID, commandKey string, principal authz.Principal, action, reason, review string, asked approvalresource.Asked, members []projections.RevocationSetMember) (*store.OperationApprovalUse, error) {
	resourceID, bound := projections.RevocationSetBinding(action, members)
	evidence := append(bound, "idempotency-key-sha256:"+crypto.SHA256Hex([]byte(commandKey)))
	state, to := "inventory", "revoked"
	switch action {
	case projections.RevocationSetActionIdentities:
		state = "lifecycle"
	case projections.RevocationSetActionHandOver:
		state, to = "lifecycle", "handed_over"
	}
	review, err := a.reviewAlreadyAsked(ctx, tenantID, principal, action, resourceID, reason, evidence, review)
	if err != nil {
		return nil, err
	}
	authority, err := a.gate.requireApproval(ctx, principal, tenantID, resourceID, policy.Action(action), &ApprovalIntent{
		ResourceKind: projections.RevocationSetApprovalKind, ResourceName: review,
		FromState: state, ToState: to, TargetVersion: 1, Reason: reason, EvidenceRefs: evidence, Facts: asked,
	})
	if err != nil {
		return nil, err
	}
	use := approvalUse(*authority)
	return &use, nil
}

// reviewAlreadyAsked keeps the wording of a request that is still open for the
// same set, state and key. Which endpoints serve a certificate changes on its
// own, and a changed sentence would replace an approval that reviewers already gave.
func (a *API) reviewAlreadyAsked(ctx context.Context, tenantID string, principal authz.Principal, action, resourceID, reason string, evidence []string,
	review string,
) (string, error) {
	want := slices.Clone(evidence)
	sort.Strings(want)
	err := a.store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		open, err := a.store.ActiveOperationApprovalsForScopeTx(ctx, tx, tenantID,
			projections.RevocationSetApprovalKind, resourceID, action, principal.Subject)
		if err != nil {
			return err
		}
		for _, request := range open {
			have := slices.Clone(request.EvidenceRefs)
			sort.Strings(have)
			if request.Reason == reason && request.ResourceName != "" && slices.Equal(have, want) {
				review = request.ResourceName
			}
		}
		return nil
	})
	return review, err
}

// setApprovalRefusal turns the gate's refusal into the problem a client reads:
// the code that says an approval is waiting (or ended), the request and what
// the approval covers. what names the command, such as "Revoking 3 identities".
func setApprovalRefusal(denial *gateError, code, what string, extra map[string]any) *apiError {
	detail := denial.detail
	if denial.approval != nil && !denial.approval.Disposition.Terminal() {
		detail = what + " needs a second person. " + detail
	}
	refusal := errStatus(denial.status, detail)
	refusal.ext = approvalRefusalExtension(code, denial.approval, extra)
	return refusal
}

// identitySetApproval asks for the approval of the set of identities that a
// bulk revocation names, when two-person control applies to any of them. It
// returns the identities it read so the revocation can use the same ones.
func (a *API) identitySetApproval(ctx context.Context, tenantID, commandKey string, principal authz.Principal, ids []string, reason string,
	authorize func(context.Context, store.Identity) error, requiresApproval func(context.Context, store.Identity) (bool, error),
) (*store.OperationApprovalUse, error) {
	selected, ok := selectedUUIDs(ids, len(ids))
	if !ok || a.orch == nil || a.store == nil {
		return nil, nil
	}
	var found []store.Identity
	for _, id := range selected {
		identity, err := a.store.GetIdentity(ctx, tenantID, id)
		if store.IsNotFound(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		found = append(found, identity)
	}
	required := false
	for _, identity := range found {
		var err error
		if required, err = requiresApproval(ctx, identity); err != nil {
			return nil, err
		}
		if required {
			break
		}
	}
	if !required {
		return nil, nil
	}
	if len(selected) > maxApprovedIdentityRevocations {
		return nil, errStatus(http.StatusBadRequest, fmt.Sprintf("name at most %d identities in a revocation that a second person approves", maxApprovedIdentityRevocations))
	}
	for _, identity := range found {
		if err := authorize(ctx, identity); err != nil {
			return nil, err
		}
	}
	foundIDs := make([]string, 0, len(found))
	for _, identity := range found {
		foundIDs = append(foundIDs, identity.ID)
	}
	members, err := a.orch.IdentityRevocationMembers(ctx, tenantID, foundIDs)
	if err != nil {
		return nil, err
	}
	review, asked := identitySetReview(found, len(selected))
	return a.requireSetApproval(ctx, tenantID, commandKey, principal, projections.RevocationSetActionIdentities,
		reason, review, asked, members)
}

func identitySetReview(found []store.Identity, selected int) (string, approvalresource.Asked) {
	named := make([]string, 0, namedMembersInReview)
	for _, identity := range found[:min(len(found), namedMembersInReview)] {
		named = append(named, fmt.Sprintf("%s (%s)", oneline.Text(identity.Name, reviewedText), identity.Status))
	}
	all := make([]string, 0, len(found))
	for _, identity := range found {
		all = append(all, fmt.Sprintf("%s (%s)", identity.Name, identity.Status))
	}
	var asked approvalresource.Asked
	asked.Each("identity", all, "none")
	review := fmt.Sprintf("%d %s: %s", selected, plural(selected, "identity", "identities"), strings.Join(named, "; "))
	if more := len(found) - len(named); more > 0 {
		review += fmt.Sprintf("; and %d more", more)
	}
	return review + ". Revoking an identity revokes its certificate and tells its deployments.", asked
}
