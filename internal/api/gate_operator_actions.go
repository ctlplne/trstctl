// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"errors"
	"net/http"
	"strconv"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/connector/native/fileaccess"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// issuanceProfileRequirement resolves the profile that governs an identity's
// issuance. An identity-level profile wins. Otherwise the configured served
// default is resolved when it exists, so a display label cannot stand in for
// the revision that will actually govern signing; a configured label without a
// stored revision is an error, never approval evidence, so it fails before any
// approval request could advertise authority the dispatcher must reject.
// It asks the rules that protect names about the certificate that the command would make;
// csrPEM is the request that comes with the command, and to the state it moves to.
func (a *API) issuanceProfileRequirement(ctx context.Context, tenantID, identityID, servedProfile, csrPEM string, to orchestrator.State) (orchestrator.ProfileApprovalRequirement, error) {
	req, err := a.selectedIssuanceRequirement(ctx, tenantID, identityID, servedProfile)
	if err != nil {
		return req, err
	}
	return req, a.protectIdentityNames(ctx, tenantID, identityID, csrPEM, to, &req)
}

// selectedIssuanceRequirement reads the chosen rule by itself.
func (a *API) selectedIssuanceRequirement(ctx context.Context, tenantID, identityID, servedProfile string) (orchestrator.ProfileApprovalRequirement, error) {
	req, err := a.orch.ProfileApprovalRequirement(ctx, tenantID, identityID)
	if err != nil || req.ProfileName != "" {
		return req, err
	}
	if servedProfile == "" {
		if servedProfile, err = a.ruleOfFirstIssuance(ctx, tenantID, identityID); err != nil || servedProfile == "" {
			return req, err
		}
	}
	return a.orch.ProfileApprovalRequirementByName(ctx, tenantID, servedProfile)
}

// ruleOfFirstIssuance is the rule of a certificate that names none and that no default rule
// covers: the organization's only rule, so that leaving the name out is no way past it. An
// identity that has its certificate goes on as it was issued, so that no renewal stops when
// an organization makes its first rule.
//
// Where the organization has several, the refusal wraps errRuleNotChosen: it stops the
// certificate, never a page about it nor the choice of a rule.
func (a *API) ruleOfFirstIssuance(ctx context.Context, tenantID, identityID string) (string, error) {
	identity, err := a.store.GetIdentity(ctx, tenantID, identityID)
	if err != nil || identity.Status != string(orchestrator.StateRequested) ||
		(identity.Kind != store.KindX509Certificate && identity.Kind != "x509") {
		return "", err
	}
	rule, err := a.ruleForUnnamedRequest(ctx, tenantID, "")
	var several *apiError
	if errors.As(err, &several) {
		refusal := errStatus(several.status, firstIssuanceRuleHint(identity))
		refusal.cause = errRuleNotChosen
		return "", refusal
	}
	return rule, err
}

// Keep the display name on one line and the command on its own. Only the ID
// returned by the tenant lookup belongs in the command.
func firstIssuanceRuleHint(identity store.Identity) string {
	return "This organization has several certificate rules and " + strconv.Quote(identity.Name) +
		" names none. Choose one on the identity page and retry issuance. For the CLI, put profile_name and reason in profile.json and run this command before retrying.\n" +
		"trstctl-cli identities profile " + fileaccess.ShellWord(identity.ID) + " -f profile.json"
}

// errRuleNotChosen marks the refusal of a first certificate that names no rule while the
// organization has several.
var errRuleNotChosen = errors.New("no certificate rule is chosen")

// revocationGate adds profile review without replacing deployment policy
// inputs or granting signing authority. It is shared by preview and execution.
func (a *API) revocationGate(ctx context.Context, tenantID string, identity store.Identity) (MutationGate, error) {
	gate := a.gate
	if gate.RequireApproval || a.orch == nil {
		return gate, nil
	}
	required, err := a.orch.RevocationRequiresApproval(ctx, tenantID, identity, gate.Profile)
	if err != nil {
		return MutationGate{}, err
	}
	gate.RequireApproval = required
	return gate, nil
}

// A selection by criteria cannot say what an approval covers, so where two
// people must decide it is refused; naming the identities or certificates one
// by one opens one approval for exactly those. Ordinary permission and policy
// denials stay unchanged.
func (g MutationGate) checkBulkRevocation(ctx context.Context, principal authz.Principal, tenantID, id string, attrs map[string]string) error {
	err := g.check(ctx, principal, tenantID, id, orchestrator.StateRevoked, attrs)
	var denial *gateError
	if errors.As(err, &denial) && denial.exactApprovalRequired {
		denial.detail = "This selection requires dual control, and a selection by owner, issuer, kind or status cannot say what a second person approves. No revocations were submitted. Name the identities or certificates to revoke (ids or certificate_ids), and one approval covers exactly those."
	}
	return err
}

// gateOperatorTransition runs the served mutation gate (RA separation, the
// ABAC deny overlay, the default-deny policy and dual control) for an issue or
// revoke that an operator action makes outside the identity transition route:
// remediation playbooks and NHI decommission. Without it those actions were a
// way around the approvals the direct route requires. Such an action carries
// no exact approval, so where dual control applies it is refused, and the
// refusal names the route that can carry one. A denial is an *apiError with
// the gate's status; any other error passes through.
func (a *API) gateOperatorTransition(ctx context.Context, p authz.Principal, tenantID, identityID string, to orchestrator.State) error {
	return a.gateTransitionDecision(ctx, p, tenantID, identityID, to, false)
}

// gateTransitionDecision is gateOperatorTransition. With approvalCarried it takes every decision
// but the approval, for a caller whose next step asks for the exact approval itself.
func (a *API) gateTransitionDecision(ctx context.Context, p authz.Principal, tenantID, identityID string, to orchestrator.State, approvalCarried bool) error {
	gate := a.gate
	if (to == orchestrator.StateIssued || to == orchestrator.StateRenewing || to == orchestrator.StateDeployed) && a.orch != nil {
		profileReq, err := a.issuanceProfileRequirement(ctx, tenantID, identityID, gate.Profile, "", to)
		if err != nil {
			return err
		}
		gate = gateWithProfileApproval(gate, profileReq)
	} else if to == orchestrator.StateRevoked && !gate.RequireApproval && a.orch != nil {
		identity, err := a.store.GetIdentity(ctx, tenantID, identityID)
		if err != nil {
			return err
		}
		gate, err = a.revocationGate(ctx, tenantID, identity)
		if err != nil {
			return err
		}
	}
	if approvalCarried {
		gate.RequireApproval = false
	}
	var resourceAttrs map[string]string
	if gate.ABAC != nil {
		var err error
		resourceAttrs, err = a.identityABACResourceAttrs(ctx, tenantID, identityID)
		if err != nil {
			return err
		}
		resourceAttrs["transition.to"] = string(to)
	}
	err := gate.check(ctx, p, tenantID, identityID, to, resourceAttrs)
	var ge *gateError
	if !errors.As(err, &ge) {
		return err
	}
	detail := ge.detail
	if ge.exactApprovalRequired {
		detail += ". This action cannot carry an exact approval. Move the identity to the state \"" + string(to) +
			"\" with POST /api/v1/identities/{id}/transitions (tool rest_transition_identity), and have a distinct approver approve it."
	}
	return errStatus(ge.status, detail)
}

// operatorGateRefusal reports whether err is the gate's refusal (as opposed
// to a shed policy pool or another failure) and its operator-facing text.
func operatorGateRefusal(err error) (string, bool) {
	var ae *apiError
	if errors.As(err, &ae) && ae.status == http.StatusForbidden {
		return ae.detail, true
	}
	return "", false
}
