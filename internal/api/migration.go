// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"

	guuid "github.com/google/uuid"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/approvalresource"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/custody"
	"trstctl.com/trstctl/internal/graph"
	"trstctl.com/trstctl/internal/migration"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/profile"
	"trstctl.com/trstctl/internal/store"
)

// The migration wave surface (epic H2).
//
// Two routes, and the split between them is the point. Assess is read-only and
// says what a migration WOULD touch and what is unknown about it; the plan
// routes are what actually runs. Keeping them apart in the API — rather than a
// dry_run flag on one endpoint — means a caller cannot accidentally execute by
// omitting a parameter, which is the failure mode a boolean invites.

// migrationAssessRequest names the cohort an operator wants assessed.
type migrationAssessRequest struct {
	PlanID string `json:"plan_id"`
	// Waves are ordered cohorts of identity IDs.
	Waves []struct {
		ID      string   `json:"id"`
		Ordinal int      `json:"ordinal"`
		Members []string `json:"members"`
	} `json:"waves"`
	RequireFullTrust bool `json:"require_full_trust"`
	MinTrustPercent  int  `json:"min_trust_percent"`
	// RevokePredecessors assesses a planned switch (P3-L4): the assessment
	// also lists the certificate each member's switch would revoke.
	RevokePredecessors bool `json:"revoke_predecessors"`
	// With the new issuer and each member's agent and trust file, the
	// assessment also reports everything the start would refuse.
	NewAuthorityID    string                 `json:"new_authority_id,omitempty"`
	NewExternalCAID   string                 `json:"new_external_ca_id,omitempty"`
	NewTrustAnchorPEM string                 `json:"new_trust_anchor_pem,omitempty"`
	MemberBindings    []migrationStartMember `json:"member_bindings,omitempty"`
}

type migrationStartRequest struct {
	PlanID         string `json:"plan_id"`
	NewAuthorityID string `json:"new_authority_id"`
	// NewExternalCAID names a vendor CA from the external CA registry as the
	// new issuer instead (P3-L2), with NewTrustAnchorPEM, the vendor root the
	// hosts trust before any successor is issued.
	NewExternalCAID   string               `json:"new_external_ca_id,omitempty"`
	NewTrustAnchorPEM string               `json:"new_trust_anchor_pem,omitempty"`
	Waves             []migrationStartWave `json:"waves"`
	// X3: hold each wave until an observer also saw new connections at every
	// member's endpoint; pause when that proof is late.
	RequireObservedTraffic       bool `json:"require_observed_traffic,omitempty"`
	ObservedTrafficWindowSeconds int  `json:"observed_traffic_window_seconds,omitempty"`
	// P3: a planned CA switch revokes each predecessor (superseded) once its
	// successor is verified live, and pauses on a failed verification.
	RevokePredecessors bool `json:"revoke_predecessors,omitempty"`
}

type migrationStartWave struct {
	ID      string                 `json:"id"`
	Ordinal int                    `json:"ordinal"`
	Members []migrationStartMember `json:"members"`
	// Confirm holds the run before this wave until a person resumes it.
	Confirm bool `json:"confirm,omitempty"`
}

type migrationStartMember struct {
	IdentityID      string `json:"identity_id"`
	AgentID         string `json:"agent_id"`
	TrustAnchorPath string `json:"trust_anchor_path"`
}

type migrationActionRequest struct {
	Reason string `json:"reason,omitempty"`
}

// migrationStartPending is the 202 body when a run's members issue under an
// approval-required profile and the exact start approval is not yet complete.
// The operator (or the console) asks reviewers to approve the named request
// with its intent digest, then posts the same start body again under a new
// Idempotency-Key.
type migrationStartPending struct {
	Status            string `json:"status"`
	Code              string `json:"code"`
	ApprovalRequestID string `json:"approval_request_id"`
	ApprovalStatus    string `json:"approval_status"`
	IntentDigest      string `json:"intent_digest"`
	RequiredApprovals int    `json:"required_approvals"`
	Disposition       string `json:"approval_disposition"`
	Detail            string `json:"detail"`
}

// migrationGatedMember is one member whose certificate profile requires a
// distinct issuance approval; its frozen issuance binding is part of what the
// reviewers approve.
type migrationGatedMember struct {
	IdentityID               string
	IssuingAuthorityID       string
	IssuingAuthoritySource   string
	TargetID                 string
	TargetRevision           string
	PredecessorCertificateID string
	PredecessorFingerprint   string
	Issuance                 store.OperationApprovalIssuanceBinding
	// ProtectedBy says which rule asks for a second person because of a name.
	ProtectedBy string
}

// migrationStartApprovalIntent is the immutable intent reviewers approve for a
// gated migration start (A40). It names the plan, the requester, the canonical
// request digest, the new authority and every gated member with its exact
// profile revision and lifetime, sorted so member order cannot fork the
// request. The standard issuance evidence prefixes are deliberately not used:
// they describe one binding, and a run may gate several.
func migrationStartApprovalIntent(tenantID, principal, planID, authorityID, requestDigest string, gated []migrationGatedMember) ApprovalIntent {
	refs := []string{"migration-intent:" + requestDigest, "authority:" + authorityID}
	var why []string
	for _, member := range gated {
		b := member.Issuance
		refs = append(refs, fmt.Sprintf("%sissuer:%s/%s:target:%s:revision:%s%sprofile:%s:profile-id:%s:profile-version:%d:profile-spec-digest:%s:ttl:%d/%d",
			migration.ApprovedMember(member.IdentityID), member.IssuingAuthoritySource, member.IssuingAuthorityID,
			member.TargetID, member.TargetRevision, migration.ApprovedPredecessor(member.PredecessorCertificateID, member.PredecessorFingerprint),
			b.ProfileName, b.ProfileID, b.ProfileVersion, b.ProfileSpecDigest, b.RequestedTTLSeconds, b.EffectiveTTLSeconds))
		if member.ProtectedBy != "" && !slices.Contains(why, member.ProtectedBy) {
			why = append(why, member.ProtectedBy)
		}
	}
	sort.Strings(refs[2:])
	sort.Strings(why)
	var facts approvalresource.Asked
	facts.Add("why a second person", strings.Join(why, " "))
	return ApprovalIntent{
		TenantID: tenantID, ResourceKind: "migration_run", ResourceID: planID, ResourceName: planID,
		Action: "start", Requester: principal,
		Reason:       "start migration plan " + planID + " whose members issue under an approval-required certificate profile",
		EvidenceRefs: refs, Facts: facts,
	}
}

func migrationApprovalUse(authority ApprovalAuthority) *migration.ApprovalUse {
	use := &migration.ApprovalUse{
		RequestID: authority.RequestID, IntentDigest: authority.IntentDigest, Requester: authority.Requester,
		ResourceKind: authority.ResourceKind, ResourceID: authority.ResourceID, Action: authority.Action,
		FromState: authority.FromState, ToState: authority.ToState, TargetVersion: authority.TargetVersion,
		RequiredApprovals: authority.RequiredApprovals, Reason: authority.Reason,
		EvidenceRefs: append([]string(nil), authority.EvidenceRefs...),
	}
	if authority.Issuance != nil {
		use.Issuance = &migration.IssuanceBinding{
			ProfileName: authority.Issuance.ProfileName, ProfileID: authority.Issuance.ProfileID,
			ProfileVersion: authority.Issuance.ProfileVersion, ProfileSpecDigest: authority.Issuance.ProfileSpecDigest,
			RequestedTTLSeconds: authority.Issuance.RequestedTTLSeconds, EffectiveTTLSeconds: authority.Issuance.EffectiveTTLSeconds,
		}
	}
	return use
}

// The native route and its MCP projection must agree on the plan being assessed.
func (req migrationAssessRequest) validatedPlan() (migration.Plan, error) {
	plan := migration.Plan{
		ID: req.PlanID, RequireFullTrust: req.RequireFullTrust,
		MinTrustPercent: req.MinTrustPercent,
	}
	for _, wv := range req.Waves {
		plan.Waves = append(plan.Waves, migration.Wave{
			ID: wv.ID, Ordinal: wv.Ordinal, Members: wv.Members, Phase: migration.PhasePlanned,
		})
	}
	if err := migration.ValidatePlan(plan); err != nil {
		return migration.Plan{}, errStatusFrom(http.StatusBadRequest, err)
	}
	for _, wave := range plan.Waves {
		for _, member := range wave.Members {
			parsed, err := guuid.Parse(member)
			if err != nil || parsed.String() != member {
				return migration.Plan{}, errStatus(http.StatusBadRequest, "assessment members must be canonical identity UUIDs")
			}
		}
	}
	return plan, nil
}

// assessMigration enumerates what a migration would touch, mutating nothing.
func (a *API) assessMigration(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	var req migrationAssessRequest
	if err := decodeJSON(r, &req); err != nil {
		a.writeError(w, errStatus(http.StatusBadRequest, "invalid JSON body: "+err.Error()))
		return
	}
	plan, err := req.validatedPlan()
	if err != nil {
		a.writeError(w, err)
		return
	}
	release, admitted := a.acquireMigrationAssessment(tenantID)
	if !admitted {
		a.writeError(w, errStatus(http.StatusTooManyRequests, "this tenant already has two migration assessments running"))
		return
	}
	defer release()
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	r = r.WithContext(ctx)

	facts, err := a.migrationFacts(r, tenantID, plan, req.RevokePredecessors)
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.addMigrationStartRefusals(ctx, tenantID, req, facts)
	if req.RevokePredecessors {
		a.writeJSON(w, http.StatusOK, migration.AssessSwitch(plan, facts))
		return
	}
	a.writeJSON(w, http.StatusOK, migration.Assess(plan, facts))
}

// acquireMigrationAssessment gives each tenant two independent read slots.
// Empty counters are removed so inactive tenants retain no capacity state.
func (a *API) acquireMigrationAssessment(tenantID string) (func(), bool) {
	a.migrationAssessMu.Lock()
	if a.migrationAssessActive[tenantID] >= 2 {
		a.migrationAssessMu.Unlock()
		return nil, false
	}
	if a.migrationAssessActive == nil {
		a.migrationAssessActive = make(map[string]int)
	}
	a.migrationAssessActive[tenantID]++
	a.migrationAssessMu.Unlock()
	return func() {
		a.migrationAssessMu.Lock()
		a.migrationAssessActive[tenantID]--
		if a.migrationAssessActive[tenantID] == 0 {
			delete(a.migrationAssessActive, tenantID)
		}
		a.migrationAssessMu.Unlock()
	}, true
}

// migrationFacts gathers what is already known about each member.
//
// It reads the trust graph (H1) and the deployment targets, and it is the reason
// the assessment can distinguish "no trust store" from "an empty trust store":
// the graph records what was OBSERVED, so a member whose host has no store node
// is a member nobody scanned, not a member confirmed bare.
func (a *API) migrationFacts(r *http.Request, tenantID string, plan migration.Plan, switching bool) (map[string]migration.MemberFacts, error) {
	out := map[string]migration.MemberFacts{}
	if a.store == nil {
		return out, nil
	}
	g, err := graph.Build(r.Context(), a.store, tenantID)
	if err != nil {
		return nil, err
	}
	targets, err := a.store.ListDeploymentTargets(r.Context(), tenantID)
	if err != nil {
		return nil, err
	}
	byID := make(map[string]store.DeploymentTarget, len(targets))
	for _, t := range targets {
		byID[t.ID] = t
	}

	memberIDs := make([]string, 0, migration.MaxCohortPlanMembers)
	for _, wave := range plan.Waves {
		memberIDs = append(memberIDs, wave.Members...)
	}
	identities, err := a.store.ListIdentitiesByIDs(r.Context(), tenantID, memberIDs)
	if err != nil {
		return nil, err
	}
	identitiesByID := make(map[string]store.Identity, len(identities))
	for _, identity := range identities {
		identitiesByID[identity.ID] = identity
	}
	for _, wv := range plan.Waves {
		for _, m := range wv.Members {
			ident, found := identitiesByID[m]
			if !found {
				// An identity we cannot read stays ABSENT from the facts map, so
				// Assess reports it as unknown rather than as assessed-and-fine.
				continue
			}
			f := migration.MemberFacts{Member: m}
			if t, found := byID[targetIDFromIdentityAttrs(ident.Attributes)]; found {
				f.HasDeploymentTarget = true
				f.HasVerifyAddress = targetHasVerifyAddress(t.Config)
				f.TrustStoresObserved = observedMigrationTrustStores(g, t)
				f.Host, f.Needs = a.migrationNeeds(r.Context(), tenantID, t)
			}
			if switching {
				f.Predecessor = a.switchPredecessorFacts(r.Context(), tenantID, ident)
			}
			out[m] = f
		}
	}
	return out, nil
}

// observedMigrationTrustStores accepts only stores reported by the target's
// assigned, certificate-authenticated host agent. A target display name may
// differ from the agent name or collide with another machine's name.
func observedMigrationTrustStores(g *graph.Graph, target store.DeploymentTarget) int {
	agentID, err := connector.TargetHostAgentID(target.Config)
	if err != nil || agentID == "" {
		return 0
	}
	count := 0
	for _, n := range g.Nodes() {
		if n.Kind == graph.KindTrustStore && n.Attrs["agent_id"] == agentID {
			count++
		}
	}
	return count
}

// targetIDFromIdentityAttrs reads the deployment target an identity is bound to.
func targetIDFromIdentityAttrs(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var attrs map[string]any
	if err := json.Unmarshal(raw, &attrs); err != nil {
		return ""
	}
	id, _ := attrs["deployment_target_id"].(string)
	return id
}

// targetHasVerifyAddress reports whether a target can ever satisfy the live gate.
//
// Absent means it cannot: D2's verification only runs against a configured
// listener, so a member without one would sit unobserved forever rather than
// failing — which is exactly the kind of silent stall the assessment exists to
// surface before the migration starts rather than during it.
func targetHasVerifyAddress(cfg json.RawMessage) bool {
	if len(cfg) == 0 {
		return false
	}
	var fields map[string]any
	if err := json.Unmarshal(cfg, &fields); err != nil {
		return false
	}
	addr, _ := fields["verify_address"].(string)
	return strings.TrimSpace(addr) != ""
}

//trstctl:mutation
func (a *API) startMigrationRun(w http.ResponseWriter, r *http.Request) {
	var req migrationStartRequest
	if err := decodeJSON(r, &req); err != nil {
		a.writeError(w, errStatus(http.StatusBadRequest, "invalid JSON body: "+err.Error()))
		return
	}
	canonical, err := json.Marshal(req)
	if err != nil {
		a.writeError(w, err)
		return
	}
	principal, err := requestPrincipalSubject(r.Context())
	if err != nil {
		a.writeError(w, err)
		return
	}
	binding := crypto.SHA256Hex(append(append([]byte("migration-start\x00"+principal+"\x00"), canonical...), '\n'))
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.mutateDurableBound(w, r, idempotencyKey, binding,
		func(ctx context.Context, tenantID string) (int, any, error) {
			if a.orch == nil || a.store == nil {
				return 0, nil, errStatus(http.StatusServiceUnavailable, "migration execution is not configured")
			}
			if err := requireMigrationIssuePermission(ctx, tenantID); err != nil {
				return 0, nil, err
			}
			if waitsForConfirmation(req.Waves) {
				return 0, nil, errStatus(http.StatusBadRequest, "confirm holds a wave of a compromise response only; pause this run instead")
			}
			run, gated, err := a.buildMigrationRun(ctx, tenantID, idempotencyKey, req)
			if err != nil {
				return 0, nil, errStatusFrom(http.StatusBadRequest, err)
			}
			if len(gated) > 0 {
				// A40: the members' profiles demand a distinct issuance approval.
				// The run starts only under an exact single-use approval of this
				// start, which the projector consumes with the run record.
				exact, ok := a.gate.Checker.(ExactApprovalChecker)
				if !ok {
					return 0, nil, errStatus(http.StatusConflict, "migration member profile requires distinct issuance approval, and this deployment has no exact single-use approval authority")
				}
				authorityRef := req.NewAuthorityID
				if strings.TrimSpace(req.NewExternalCAID) != "" {
					authorityRef = "external:" + strings.TrimSpace(req.NewExternalCAID)
				}
				intent := migrationStartApprovalIntent(tenantID, principal, req.PlanID, authorityRef, binding, gated)
				authority, approved, reason := exact.AuthorizeApproval(ctx, intent)
				if authority.Failure != nil {
					return 0, nil, authority.Failure
				}
				if authority.RequestID == "" || authority.IntentDigest == "" || authority.Requester != principal ||
					authority.ResourceKind != intent.ResourceKind || authority.ResourceID != intent.ResourceID || authority.Action != intent.Action {
					return 0, nil, errStatus(http.StatusConflict, "migration start approval drifted from this exact request; review the plan and start again")
				}
				if !approved {
					if reason == "" {
						reason = "this exact migration start awaits distinct approval"
					}
					if authority.Disposition.Terminal() {
						return 0, nil, errStatus(http.StatusConflict, fmt.Sprintf("migration start approval request %s (%s) is %s: %s; a new plan start creates a new request",
							authority.RequestID, authority.IntentDigest, authority.Disposition, reason))
					}
					// The answer is not recorded under the key: after the approval the same start,
					// under the same key, runs.
					return 0, nil, &waitingAnswer{status: http.StatusAccepted, body: migrationStartPending{
						Status: "pending_approval", Code: "migration_approval_required",
						ApprovalRequestID: authority.RequestID, ApprovalStatus: string(authority.Disposition), IntentDigest: authority.IntentDigest,
						RequiredApprovals: authority.RequiredApprovals, Disposition: string(authority.Disposition),
						Detail: "a member needs a second person; approve request " + authority.RequestID +
							" with its intent digest, then post this exact start again with the same Idempotency-Key",
					}}
				}
				run.Approval = migrationApprovalUse(authority)
			}
			started, actions, err := migration.StartRun(run)
			if err != nil {
				return 0, nil, errStatusFrom(http.StatusBadRequest, err)
			}
			recorded, err := a.orch.RecordMigrationRun(ctx, tenantID,
				orchestrator.MigrationEventID(tenantID, started.ID, "start"), started, actions)
			if err != nil {
				return 0, nil, err
			}
			return http.StatusCreated, recorded.Run, nil
		})
}

func waitsForConfirmation(waves []migrationStartWave) bool {
	return slices.ContainsFunc(waves, func(wave migrationStartWave) bool { return wave.Confirm })
}

func (a *API) buildMigrationRun(ctx context.Context, tenantID, idempotencyKey string, req migrationStartRequest) (migration.Run, []migrationGatedMember, error) {
	req.PlanID = strings.TrimSpace(req.PlanID)
	req.NewAuthorityID = strings.TrimSpace(req.NewAuthorityID)
	if req.NewExternalCAID = strings.TrimSpace(req.NewExternalCAID); req.NewExternalCAID != "" {
		if req.PlanID == "" || len(req.Waves) == 0 || req.NewAuthorityID != "" {
			return migration.Run{}, nil, errors.New("plan_id, new_external_ca_id (without new_authority_id), and at least one wave are required")
		}
	} else if req.PlanID == "" || len(req.Waves) == 0 || guuid.Validate(req.NewAuthorityID) != nil {
		return migration.Run{}, nil, errors.New("plan_id, new_authority_id, and at least one wave are required")
	}
	issuer, err := a.migrationIssuer(ctx, tenantID, req.NewAuthorityID, req.NewExternalCAID, req.NewTrustAnchorPEM)
	if err != nil {
		return migration.Run{}, nil, err
	}
	return a.assembleMigrationRun(ctx, tenantID, idempotencyKey, req, issuer)
}

// migrationNewIssuer is who signs a run's successors and the anchor hosts trust.
type migrationNewIssuer struct {
	id, source        string
	anchorPEM         []byte
	anchorFingerprint string
}

// migrationIssuer resolves a run's new issuer: a trstctl CA authority, or an
// external CA of the registry with the root the caller supplies.
func (a *API) migrationIssuer(ctx context.Context, tenantID, authorityID, externalCAID, externalAnchor string) (migrationNewIssuer, error) {
	if externalCAID != "" {
		return a.externalMigrationIssuer(ctx, tenantID, externalCAID, externalAnchor)
	}
	var none migrationNewIssuer
	authority, err := a.store.GetCAAuthority(ctx, tenantID, authorityID)
	if err != nil || authority.Status != "active" {
		return none, errors.New("new_authority_id must name an active CA authority in this tenant")
	}
	// The named authority is the anchor hosts will trust. It is also the
	// issuer, unless it is an imported offline root (A36): that key never
	// enters the signer, so successors are minted by its one active
	// signer-backed intermediate while the root certificate stays the anchor.
	issuer := authority
	if strings.TrimSpace(authority.SignerHandle) == "" {
		authorities, err := a.store.ListCAAuthorities(ctx, tenantID)
		if err != nil {
			return none, err
		}
		if issuer, err = migrationIssuingAuthority(authority, authorities); err != nil {
			return none, err
		}
	}
	// A client has to trust the root above the CA, and a trust file takes one
	// certificate, so only the top of the authority's chain is distributed.
	anchorPEM, anchor, err := topOfChain([]byte(authority.CertificatePEM))
	if err != nil || !anchor.IsCA {
		return none, errors.New("new_authority_id has no parseable CA certificate")
	}
	return migrationNewIssuer{id: issuer.ID, anchorPEM: anchorPEM, anchorFingerprint: anchor.SHA256Fingerprint}, nil
}

// topOfChain returns the last certificate of a CA's stored chain, its root.
func topOfChain(chainPEM []byte) ([]byte, certinfo.Info, error) {
	if len(chainPEM) == 0 || len(chainPEM) > 64<<10 {
		return nil, certinfo.Info{}, errors.New("no bounded public CA certificate")
	}
	rest, err := certinfo.CanonicalCertificateChainPEM(chainPEM)
	if err != nil {
		return nil, certinfo.Info{}, err
	}
	var top *pem.Block
	for {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			break
		}
		top = block
	}
	if top == nil {
		return nil, certinfo.Info{}, errors.New("no public CA certificate")
	}
	anchorPEM := pem.EncodeToMemory(top)
	anchor, err := certinfo.Inspect(anchorPEM)
	return anchorPEM, anchor, err
}

// migrationTrustHeld says why a host needs no new anchor: the certificate it
// serves now chains to the same root, or its agent has reported that root in the
// system's trust store. It is empty when the root has to be distributed.
func (a *API) migrationTrustHeld(ctx context.Context, tenantID string, predecessor store.Certificate, rootFingerprint, agentID string) (string, error) {
	rootFingerprint = cleanMigrationFingerprint(rootFingerprint)
	if caID, err := a.store.ExactIssuedCertificateAuthority(ctx, tenantID, predecessor.Serial); err == nil && caID != "" {
		authority, err := a.store.GetCAAuthority(ctx, tenantID, caID)
		if err != nil && !store.IsNotFound(err) {
			return "", err
		}
		if _, root, chainErr := topOfChain([]byte(authority.CertificatePEM)); err == nil && chainErr == nil &&
			cleanMigrationFingerprint(root.SHA256Fingerprint) == rootFingerprint {
			return "the certificate this service has now chains to the same root, so its clients trust it already", nil
		}
	}
	held, err := a.store.HostTrustStoreHolds(ctx, tenantID, agentID, rootFingerprint)
	if err != nil || !held {
		return "", err
	}
	return "the host's last inventory shows the root in the system trust store", nil
}

// externalMigrationIssuer resolves a switch to a vendor CA (P3-L2): the
// external CA registry's authority signs each host member's CSR, and the
// vendor root the request supplies is distributed and read back first.
func (a *API) externalMigrationIssuer(ctx context.Context, tenantID, externalCAID, externalAnchor string) (migrationNewIssuer, error) {
	var none migrationNewIssuer
	if a.externalCAs == nil {
		return none, errors.New("new_external_ca_id needs the external CA registry, which this deployment does not serve")
	}
	cas, err := a.externalCAs.ListExternalCAs(ctx, tenantID)
	if err != nil {
		return none, err
	}
	known := false
	for _, c := range cas {
		if c.ID == externalCAID {
			known = c.Status == "available"
		}
	}
	if !known {
		return none, errors.New("new_external_ca_id must name an available external CA in this tenant")
	}
	if raw := strings.TrimSpace(externalAnchor); raw == "" || len(raw) > 64<<10 {
		return none, errors.New("new_trust_anchor_pem must be the external CA's root certificate (at most 64 KiB)")
	}
	// Hosts write this anchor to a file. Only the certificate goes on: text
	// around the PEM block, PEM headers and further blocks are refused, and the
	// run carries the re-encoded certificate, not the request's bytes.
	anchorPEM, canonicalErr := certinfo.CanonicalCertificatePEM([]byte(externalAnchor))
	if canonicalErr != nil {
		return none, errors.New("new_trust_anchor_pem must be exactly one CA certificate PEM block, with no other text, headers or blocks")
	}
	anchor, err := certinfo.Inspect(anchorPEM)
	if err != nil || !anchor.IsCA {
		return none, errors.New("new_trust_anchor_pem is not a parseable CA certificate")
	}
	return migrationNewIssuer{id: externalCAID, source: "external", anchorPEM: anchorPEM, anchorFingerprint: anchor.SHA256Fingerprint}, nil
}

// assembleMigrationRun builds a run's waves and members under one issuer and
// public anchor.
func (a *API) assembleMigrationRun(ctx context.Context, tenantID, idempotencyKey string, req migrationStartRequest,
	issuer migrationNewIssuer) (migration.Run, []migrationGatedMember, error) {
	run := migration.Run{ID: orchestrator.MigrationRunID(tenantID, idempotencyKey), PlanID: req.PlanID,
		RequireObservedTraffic: req.RequireObservedTraffic, ObservedTrafficWindowSeconds: req.ObservedTrafficWindowSeconds,
		RevokePredecessors: req.RevokePredecessors}
	var gated []migrationGatedMember
	for _, requestedWave := range req.Waves {
		wave := migration.RunWave{ID: strings.TrimSpace(requestedWave.ID), Ordinal: requestedWave.Ordinal, Confirm: requestedWave.Confirm}
		for _, requestedMember := range requestedWave.Members {
			member, gatedMember, err := a.buildMigrationMember(ctx, tenantID, issuer.id, issuer.anchorPEM, issuer.anchorFingerprint,
				requestedMember.IdentityID, requestedMember.AgentID, requestedMember.TrustAnchorPath)
			if err != nil {
				return migration.Run{}, nil, err
			}
			member.Binding.IssuingAuthoritySource = issuer.source
			if gatedMember != nil {
				gatedMember.IssuingAuthoritySource = issuer.source
				gated = append(gated, *gatedMember)
			}
			wave.Members = append(wave.Members, member)
		}
		run.Waves = append(run.Waves, wave)
	}
	if run.RevokePredecessors {
		if err := a.bindSwitchPredecessorAuthorities(ctx, tenantID, &run); err != nil {
			return migration.Run{}, nil, err
		}
	}
	if err := migration.ValidateExecutableRunForStart(run); err != nil {
		return migration.Run{}, nil, err
	}
	return run, gated, nil
}

// bindSwitchPredecessorAuthorities names, for a planned switch (P3), the
// trstctl CA that issued each member's predecessor: the one that revokes it
// once the successor is live. A predecessor no trstctl CA issued is refused
// rather than left unrevoked.
func (a *API) bindSwitchPredecessorAuthorities(ctx context.Context, tenantID string, run *migration.Run) error {
	for wi := range run.Waves {
		for mi := range run.Waves[wi].Members {
			member := &run.Waves[wi].Members[mi]
			cert, err := a.store.GetCertificate(ctx, tenantID, member.Binding.PredecessorCertificateID)
			if err != nil {
				return fmt.Errorf("switch member %s: its current certificate is no longer inventoried", member.IdentityID)
			}
			revoker, err := a.switchPredecessorRevoker(ctx, tenantID, cert)
			if err != nil {
				return fmt.Errorf("switch member %s: %w", member.IdentityID, err)
			}
			member.Binding.PredecessorCAID = revoker.caID
			if revoker.externalCAID != "" {
				member.Binding.PredecessorExternalCAID = revoker.externalCAID
			}
		}
	}
	return nil
}

var (
	// errSwitchPredecessorNotRevocable is why a switch cannot revoke a
	// member's current certificate: neither one trstctl CA nor an external
	// CA the registry knows issued it.
	errSwitchPredecessorNotRevocable = errors.New("its current certificate does not resolve to exactly one trstctl CA, or an external CA, that can revoke it")
	// errSwitchPredecessorVendorCannotRevoke is a predecessor an external CA
	// issued whose integration cannot revoke it (P3-L2).
	errSwitchPredecessorVendorCannotRevoke = errors.New("its current certificate was issued by an external CA whose integration cannot revoke it")
)

// switchRevoker is the authority a planned switch revokes a predecessor
// through: a trstctl CA, or the external CA that issued it (P3-L2).
type switchRevoker struct {
	caID, externalCAID, name string
}

// switchPredecessorRevoker names the authority that revokes cert in a
// planned switch: the trstctl CA that issued it, or else the external CA the
// registry issued it through, when that CA's integration can revoke.
func (a *API) switchPredecessorRevoker(ctx context.Context, tenantID string, cert store.Certificate) (switchRevoker, error) {
	if caID, err := a.store.ExactIssuedCertificateAuthority(ctx, tenantID, cert.Serial); err == nil && strings.TrimSpace(caID) != "" {
		return switchRevoker{caID: caID}, nil
	}
	external := strings.TrimSpace(cert.IssuingExternalCAID)
	if external == "" || a.externalCAs == nil {
		return switchRevoker{}, errSwitchPredecessorNotRevocable
	}
	cas, err := a.externalCAs.ListExternalCAs(ctx, tenantID)
	if err != nil {
		return switchRevoker{}, err
	}
	for _, c := range cas {
		if c.ID != external {
			continue
		}
		if bySerial, byCertificate := externalCARevocation(c); !bySerial && !byCertificate {
			return switchRevoker{}, errSwitchPredecessorVendorCannotRevoke
		}
		return switchRevoker{externalCAID: external, name: c.Name}, nil
	}
	return switchRevoker{}, errSwitchPredecessorNotRevocable
}

// switchPredecessorFacts reads, for the assessment of a planned switch
// (P3-L4), the certificate the start would bind as the member's predecessor
// and the CA that would revoke it, by the same rules as the start.
func (a *API) switchPredecessorFacts(ctx context.Context, tenantID string, ident store.Identity) *migration.PredecessorFacts {
	cert, err := a.migrationPredecessorCertificate(ctx, tenantID, ident)
	if err != nil {
		return &migration.PredecessorFacts{Problem: err.Error()}
	}
	out := &migration.PredecessorFacts{CertificateID: cert.ID, Serial: cert.Serial, Fingerprint: cleanMigrationFingerprint(cert.Fingerprint)}
	revoker, err := a.switchPredecessorRevoker(ctx, tenantID, cert)
	if err != nil {
		out.Problem = err.Error()
		return out
	}
	caID := revoker.caID
	out.CAID, out.ExternalCAID = caID, revoker.externalCAID
	if revoker.externalCAID != "" {
		out.CAName = revoker.name
	} else if caID == a.platformIssuingCAID {
		out.CAName = "trstctl platform CA"
	} else if authority, err := a.store.GetCAAuthority(ctx, tenantID, caID); err == nil {
		out.CAName = authority.CommonName
	}
	return out
}

func (a *API) buildMigrationMember(
	ctx context.Context,
	tenantID string,
	authorityID string,
	anchorPEM []byte,
	anchorFingerprint, identityID, agentID, anchorPath string,
) (migration.RunMember, *migrationGatedMember, error) {
	identityID, agentID, anchorPath = strings.TrimSpace(identityID), strings.TrimSpace(agentID), strings.TrimSpace(anchorPath)
	if identityID == "" || (agentID != "" && guuid.Validate(agentID) != nil) {
		return migration.RunMember{}, nil, errors.New("each migration member requires identity_id, and agent_id must name an enrolled agent when given")
	}
	ident, err := a.store.GetIdentity(ctx, tenantID, identityID)
	if err != nil {
		return migration.RunMember{}, nil, errors.New("migration member identity does not exist in this tenant")
	}
	if ident.Kind != store.KindX509Certificate {
		return migration.RunMember{}, nil, errors.New("migration members must be X.509 certificate identities")
	}
	if ident.Status != string(orchestrator.StateDeployed) {
		return migration.RunMember{}, nil, errors.New("migration members must already be deployed")
	}
	// A move to another CA is a new issuance, not a renewal.
	profileRequirement, err := a.issuanceProfileRequirement(ctx, tenantID, identityID, a.gate.Profile, "", "")
	if err != nil {
		return migration.RunMember{}, nil, err
	}
	issuance := profileRequirement.IssuanceBinding()
	targetID := targetIDFromIdentityAttrs(ident.Attributes)
	if targetID == "" {
		return migration.RunMember{}, nil, errors.New("migration member has no deployment target binding")
	}
	target, err := a.store.GetDeploymentTarget(ctx, tenantID, targetID)
	if err != nil || !target.Enabled {
		return migration.RunMember{}, nil, errors.New("migration member target must be an enabled connector target")
	}
	executionModel, err := a.migrationMemberExecutor(ctx, tenantID, target, agentID, anchorPath)
	if err != nil {
		return migration.RunMember{}, nil, err
	}
	predecessor, err := a.migrationPredecessorCertificate(ctx, tenantID, ident)
	if err != nil {
		return migration.RunMember{}, nil, err
	}
	info, err := certinfo.Inspect(predecessor.CertificateDER)
	if err != nil {
		return migration.RunMember{}, nil, errors.New("migration member predecessor certificate could not be read")
	}
	subjectCommonName, subjectDNSNames, subjectIPAddresses, subjectEmailAddresses, subjectURIs, err := migrationMemberSubject(info)
	if err != nil {
		return migration.RunMember{}, nil, err
	}
	// The new certificate asks for every name of the one before, not only for the identity's.
	// They were judged when that one was issued for this identity, and otherwise not.
	names := profile.AskedFromNames(slices.Concat([]string{subjectCommonName}, subjectDNSNames, subjectIPAddresses, subjectEmailAddresses, subjectURIs)...)
	held, err := orchestrator.HoldsNames(ctx, a.store, tenantID, ident.ID, names, predecessor.ID)
	if err != nil {
		return migration.RunMember{}, nil, err
	}
	if !held {
		names.Add(ident.Name)
		if err := a.protectNames(ctx, tenantID, &profileRequirement, names, false); err != nil {
			return migration.RunMember{}, nil, err
		}
	}
	var gated *migrationGatedMember
	if a.gate.RequireApproval || profileRequirement.RequiresApproval {
		// A40: not a refusal any more. The member is admitted and the start
		// itself becomes the approved operation; the frozen issuance binding
		// travels in the approval intent so a profile edit cannot slip in.
		if issuance == nil {
			return migration.RunMember{}, nil, errors.New("migration member profile requires distinct issuance approval but has no frozen issuance binding")
		}
		gated = &migrationGatedMember{IdentityID: identityID, Issuance: *issuance, ProtectedBy: profileRequirement.ProtectedBy}
	}
	verifyAddress, verifyServerName := migrationVerifyTarget(target.Config)
	if verifyAddress == "" && executionModel != migration.ExecutionCloudStore {
		return migration.RunMember{}, nil, errors.New("migration member target must configure verify_address")
	}
	observedAddresses, err := migration.ObservedAddresses(target.Config)
	if err != nil {
		return migration.RunMember{}, nil, fmt.Errorf("migration member target: %w", err)
	}
	connectorName, routed := migrationRoutingAttrs(ident.Attributes)
	if connectorName != "" && connectorName != target.Type {
		return migration.RunMember{}, nil, errors.New("identity connector binding conflicts with its deployment target")
	}
	if routed == "" {
		routed = target.Name
	}
	if executionModel == migration.ExecutionCloudStore {
		if err := a.cloudStorePredecessorInstalled(ctx, tenantID, routed, predecessor.Fingerprint); err != nil {
			return migration.RunMember{}, nil, err
		}
	}
	trustHeld := ""
	if executionModel == migration.ExecutionHost {
		if trustHeld, err = a.migrationTrustHeld(ctx, tenantID, predecessor, anchorFingerprint, agentID); err != nil {
			return migration.RunMember{}, nil, err
		}
	}
	member := migration.RunMember{IdentityID: identityID, Binding: migration.MemberBinding{
		IssuingAuthorityID: authorityID,
		Issuance: &migration.IssuanceBinding{
			ProfileName: issuance.ProfileName, ProfileID: issuance.ProfileID,
			ProfileVersion: issuance.ProfileVersion, ProfileSpecDigest: issuance.ProfileSpecDigest,
			RequestedTTLSeconds: issuance.RequestedTTLSeconds, EffectiveTTLSeconds: issuance.EffectiveTTLSeconds,
		},
		TargetID: target.ID, TargetRevision: target.RevisionID, Connector: target.Type,
		Target: routed, TargetConfig: append(json.RawMessage(nil), target.Config...), RequiredAgentID: agentID,
		TrustAnchorPath: anchorPath, TrustAnchorPEM: append([]byte(nil), anchorPEM...),
		TrustAnchorFingerprint: cleanMigrationFingerprint(anchorFingerprint),
		VerifyAddress:          verifyAddress, VerifyServerName: verifyServerName,
		SubjectCommonName: subjectCommonName, SubjectDNSNames: subjectDNSNames, SubjectIPAddresses: subjectIPAddresses,
		SubjectEmailAddresses: subjectEmailAddresses, SubjectURIs: subjectURIs,
		PredecessorCertificateID: predecessor.ID,
		PredecessorFingerprint:   cleanMigrationFingerprint(predecessor.Fingerprint),
		PredecessorNotAfter:      predecessor.NotAfter,
		TrustAlreadyHeld:         trustHeld,
		PredecessorSource:        predecessor.Source,
		PredecessorExternalCAID:  predecessor.IssuingExternalCAID,
		ExecutionModel:           executionModel,
		ObservedAddresses:        observedAddresses,
	}}
	if gated != nil {
		gated.IssuingAuthorityID = member.Binding.IssuingAuthorityID
		gated.TargetID = member.Binding.TargetID
		gated.TargetRevision = member.Binding.TargetRevision
		gated.PredecessorCertificateID = member.Binding.PredecessorCertificateID
		gated.PredecessorFingerprint = member.Binding.PredecessorFingerprint
	}
	return member, gated, nil
}

// migrationMemberExecutor decides where a member's leaf work runs and checks
// the agent the operator named can run it. A host target binds its exact
// host agent, which also writes the trust anchor at trust_anchor_path. A
// network appliance (A33) binds the network relay the operator names — the
// one that will install the control-plane issued successor and re-bind the
// predecessor on rollback — and takes no trust_anchor_path, because a relay
// cannot write a trust store on an appliance and the appliance has none this
// control plane manages: the hosts that must trust the new anchor are members
// of their own. A member named with no agent is a cloud-store member (A166).
func (a *API) migrationMemberExecutor(ctx context.Context, tenantID string, target store.DeploymentTarget, agentID, anchorPath string) (string, error) {
	if agentID == "" {
		return a.cloudStoreMemberExecutor(ctx, tenantID, target, anchorPath)
	}
	if !custody.TargetExecutorIsAgent(target.Config) {
		return "", errors.New("migration member target must be an enabled connector target executed by an enrolled agent")
	}
	vantage, _ := connector.EffectiveTargetVantage(target.Type, target.Config)
	switch {
	case vantage == connector.VantageHostAgent && relay.ExecutesOnHost(target.Type):
		if anchorPath == "" {
			return "", errors.New("a host member requires trust_anchor_path: its host agent installs the new anchor there before the successor is issued")
		}
		assignedAgentID, err := connector.TargetHostAgentID(target.Config)
		if err != nil || assignedAgentID == "" || assignedAgentID != agentID {
			return "", errors.New("migration member agent_id must match the target's assigned host agent")
		}
		agent, err := a.store.GetAgent(ctx, tenantID, agentID)
		if err != nil || agent.Status != "active" || !sourceKindsContain(agent.Roles, mtls.AgentRoleHost) {
			return "", errors.New("agent_id must name an active host-role agent in this tenant")
		}
		return migration.ExecutionHost, nil
	case vantage == connector.VantageNetworkRelay:
		if anchorPath != "" {
			return "", errors.New("an appliance member takes no trust_anchor_path: a network relay cannot write a trust store on an appliance; name the hosts that must trust the new anchor as members of their own")
		}
		if err := migrationRollbackRefusal(target); err != nil {
			return "", err
		}
		// Credential redemption hands material only to the agent the target
		// names, so the appliance must already be assigned to this relay.
		var assignment struct {
			RequiredAgentID string `json:"required_agent_id"`
		}
		if json.Unmarshal(target.Config, &assignment) != nil || strings.TrimSpace(assignment.RequiredAgentID) != agentID {
			return "", errors.New("migration member agent_id must match the network relay the target names in required_agent_id; assign the target to that relay first")
		}
		agent, err := a.store.GetAgent(ctx, tenantID, agentID)
		if err != nil || agent.Status != "active" || !sourceKindsContain(agent.Roles, mtls.AgentRoleNetwork) {
			return "", errors.New("agent_id must name an active network-role relay in this tenant for an appliance target")
		}
		return migration.ExecutionAppliance, nil
	default:
		return "", errors.New("migration member target must be a host-agent, network-appliance or cloud certificate store connector")
	}
}

// cloudStoreMemberExecutor admits a cloud certificate store as a member with no
// agent (A166). Where a tenant has no network relay enrolled, the control
// plane's own client carries the cloud stores (A59): it installs the
// control-plane issued successor, reads the store back as the live gate and
// re-binds the predecessor on rollback. Once a relay is enrolled the stores'
// work executes there, so the member is that relay's, named as its agent_id.
// A store whose API cannot restore a predecessor is refused with the reason,
// as an appliance family without a re-bind is.
func (a *API) cloudStoreMemberExecutor(ctx context.Context, tenantID string, target store.DeploymentTarget, anchorPath string) (string, error) {
	if !connector.ControlPlaneCarriesNatively(target.Type) {
		return "", errors.New("migration member requires an enrolled agent_id unless its target is a cloud certificate store the control plane carries")
	}
	if anchorPath != "" {
		return "", errors.New("a cloud-store member takes no trust_anchor_path: the store holds no trust store this control plane manages; name the hosts that must trust the new anchor as members of their own")
	}
	if custody.TargetExecutorIsAgent(target.Config) {
		return "", errors.New("this cloud-store target is assigned to an agent executor; name that relay as the member's agent_id")
	}
	if err := migrationRollbackRefusal(target); err != nil {
		return "", err
	}
	hasRelay, err := a.store.TenantHasNetworkRelay(ctx, tenantID)
	if err != nil {
		return "", err
	}
	if hasRelay {
		return "", errors.New("this tenant has a network relay enrolled, so cloud-store work executes there: assign the target to that relay (executor agent, required_agent_id) and name the relay as the member's agent_id")
	}
	return migration.ExecutionCloudStore, nil
}

// migrationRollbackRefusal refuses a relay- or control-plane-executed target a
// run could not put back: a family with no re-bind, with the provider's
// reason, or a re-bind family whose target lacks the binding that makes its
// deploys fingerprint-named (the same rule the target's rollback readiness
// reports).
func migrationRollbackRefusal(target store.DeploymentTarget) error {
	if !connector.CanExecuteRollback(target.Type) {
		reason := ""
		if why := connector.RollbackUnsupportedReason(target.Type); why != "" {
			reason = ": " + why
		}
		return fmt.Errorf("%s has no executable rollback, so a run could not restore its predecessor%s; migrate it with a reviewed connector target deploy once its clients trust the new anchor", target.Type, reason)
	}
	if why := rebindBindingMissing(target.Type, target.Config); why != "" {
		return fmt.Errorf("a run could not restore this target's predecessor: %s", why)
	}
	return nil
}

// cloudStorePredecessorInstalled requires the predecessor to be in the store
// under its fingerprint-named object: a cloud-store rollback re-binds that
// object, which exists only if trstctl delivered the predecessor to this target
// (A58).
func (a *API) cloudStorePredecessorInstalled(ctx context.Context, tenantID, route, fingerprint string) error {
	delivered, err := a.store.DeployDeliveredToTarget(ctx, tenantID, route, fingerprint)
	if err != nil {
		return err
	}
	if !delivered {
		return errors.New("a cloud-store member's predecessor was never delivered to this target through trstctl, so the store holds no fingerprint-named certificate a rollback could re-bind; deploy the identity to this target once more first")
	}
	return nil
}

// migrationPredecessorCertificate resolves the leaf a member serves today
// (A34). The receipt of the identity's last completed deploy, verified host
// renewal or rollback names the fingerprint its target verifiably received,
// whichever authority issued that leaf: an externally issued predecessor is
// migrated exactly like a locally issued one, and the binding records where
// it came from. An identity with no such receipt falls back to its one active
// internally issued leaf, as before. A receipt whose leaf is not inventoried
// or no longer active is refused by name rather than guessed around.
func (a *API) migrationPredecessorCertificate(ctx context.Context, tenantID string, ident store.Identity) (store.Certificate, error) {
	receipt, found, err := a.store.LatestServedCertificateReceipt(ctx, tenantID, ident.ID)
	if err != nil {
		return store.Certificate{}, err
	}
	if found {
		cert, err := a.store.GetCertificateByFingerprint(ctx, tenantID, receipt.Fingerprint)
		if store.IsNotFound(err) {
			return store.Certificate{}, errors.New("migration member's last delivered certificate is not inventoried; the predecessor must be an inventoried active leaf")
		}
		if err != nil {
			return store.Certificate{}, err
		}
		if cert.Status != "active" {
			return store.Certificate{}, fmt.Errorf("migration member's last delivered certificate is %s, not active", cert.Status)
		}
		return cert, nil
	}
	certs, err := a.store.ListActiveIssuedCertificatesForIdentity(ctx, tenantID, ident.OwnerID, ident.Name)
	if err != nil || len(certs) != 1 {
		return store.Certificate{}, errors.New("migration member must serve exactly one active predecessor certificate: no delivery receipt names one and the identity has no single active internally issued leaf")
	}
	return certs[0], nil
}

// migrationIssuingAuthority picks the authority that signs successors for a
// run whose new authority is the given one (A36).
//
// A signer-backed authority issues for itself. An imported offline root has no
// signer handle, so it can be the anchor but never the issuer; the run then
// issues under the root's one active signer-backed intermediate, imported
// through the offline-intermediate ceremony. Two such intermediates make the
// choice an operator's, not a guess: they name the issuing intermediate
// instead, which also makes that intermediate the distributed anchor. An
// intermediate without a signer key, or any inactive authority, cannot issue.
func migrationIssuingAuthority(authority store.CAAuthority, authorities []store.CAAuthority) (store.CAAuthority, error) {
	if authority.Status != "active" {
		return store.CAAuthority{}, errors.New("new_authority_id must name an active CA authority in this tenant")
	}
	if strings.TrimSpace(authority.SignerHandle) != "" {
		return authority, nil
	}
	if authority.Kind != "root" {
		return store.CAAuthority{}, errors.New("new_authority_id names an intermediate with no signer key; only a signer-backed authority or an imported offline root with a signer-backed intermediate can issue successors")
	}
	var issuers []store.CAAuthority
	for _, candidate := range authorities {
		if candidate.Status != "active" || strings.TrimSpace(candidate.SignerHandle) == "" ||
			candidate.ParentID == nil || *candidate.ParentID != authority.ID {
			continue
		}
		issuers = append(issuers, candidate)
	}
	switch len(issuers) {
	case 0:
		return store.CAAuthority{}, errors.New("new_authority_id names an offline root with no active signer-backed intermediate; import one through the offline-intermediate ceremony before migrating to this root")
	case 1:
		return issuers[0], nil
	default:
		return store.CAAuthority{}, errors.New("new_authority_id names an offline root with more than one active signer-backed intermediate; name the issuing intermediate as the new authority instead")
	}
}

// migrationMemberSubject freezes what the successor may certify from the
// predecessor's identifiers (A35, extended): DNS names, IP addresses,
// rfc822Names and URIs each on their own half of the binding, exactly as the
// predecessor carried them, so the successor asserts every identity some
// client relies on and nothing more. The common name follows the first DNS
// name, else the first address, else the first rfc822Name, else the first URI.
func migrationMemberSubject(info certinfo.Info) (commonName string, dnsNames, ipAddresses, emailAddresses, uris []string, err error) {
	seen := map[string]bool{}
	for _, name := range info.DNSNames {
		name = strings.TrimSpace(name)
		if key := strings.ToLower(name); name != "" && !seen[key] {
			seen[key] = true
			dnsNames = append(dnsNames, name)
		}
	}
	for _, raw := range info.IPAddresses {
		ip := net.ParseIP(strings.TrimSpace(raw))
		if ip == nil {
			return "", nil, nil, nil, nil, errors.New("migration member predecessor carries an unreadable IP address")
		}
		if key := ip.String(); !seen["ip:"+key] {
			seen["ip:"+key] = true
			ipAddresses = append(ipAddresses, key)
		}
	}
	for _, raw := range info.EmailAddresses {
		email := strings.TrimSpace(raw)
		if key := "email:" + strings.ToLower(email); email != "" && !seen[key] {
			seen[key] = true
			emailAddresses = append(emailAddresses, email)
		}
	}
	for _, raw := range info.URIs {
		uri := strings.TrimSpace(raw)
		if key := "uri:" + uri; uri != "" && !seen[key] {
			seen[key] = true
			uris = append(uris, uri)
		}
	}
	switch {
	case len(dnsNames) > 0:
		commonName = dnsNames[0]
	case len(ipAddresses) > 0:
		commonName = ipAddresses[0]
	case len(emailAddresses) > 0:
		commonName = emailAddresses[0]
	case len(uris) > 0:
		commonName = uris[0]
	default:
		return "", nil, nil, nil, nil, errors.New("migration member predecessor carries no DNS name, IP address, email address or URI")
	}
	return commonName, dnsNames, ipAddresses, emailAddresses, uris, nil
}

func migrationVerifyTarget(cfg json.RawMessage) (string, string) {
	var fields map[string]any
	if json.Unmarshal(cfg, &fields) != nil {
		return "", ""
	}
	address, _ := fields["verify_address"].(string)
	serverName, _ := fields["verify_server_name"].(string)
	return strings.TrimSpace(address), strings.TrimSpace(serverName)
}

func migrationRoutingAttrs(raw json.RawMessage) (string, string) {
	var attrs map[string]any
	if json.Unmarshal(raw, &attrs) != nil {
		return "", ""
	}
	first := func(keys ...string) string {
		for _, key := range keys {
			if value, ok := attrs[key].(string); ok && strings.TrimSpace(value) != "" {
				return strings.TrimSpace(value)
			}
		}
		return ""
	}
	return first("connector", "deployment_connector", "connector_name"),
		first("deployment_route", "target", "deployment_target", "deployment_location")
}

func cleanMigrationFingerprint(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	value = strings.TrimPrefix(value, "sha256:")
	return strings.ReplaceAll(value, ":", "")
}

func (a *API) listMigrationRuns(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	rows, err := a.store.ListMigrationRuns(r.Context(), tenantID, 100)
	if err != nil {
		a.writeError(w, err)
		return
	}
	items := make([]migrationRunView, 0, len(rows))
	for _, row := range rows {
		view, err := a.migrationRunViewFor(r.Context(), tenantID, row.Run)
		if err != nil {
			a.writeError(w, err)
			return
		}
		items = append(items, view)
	}
	counts, err := a.store.CountMigrationRuns(r.Context(), tenantID)
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, migrationRunListResponse{
		Items:   items,
		Summary: migrationRunSummary{Total: counts.Total, Active: counts.Active, Attention: counts.Attention},
	})
}

// migrationRunSummary counts every run, not only the newest 100 listed.
type migrationRunSummary struct {
	Total     int `json:"total"`
	Active    int `json:"active"`
	Attention int `json:"attention"`
}

type migrationRunListResponse struct {
	Items   []migrationRunView  `json:"items"`
	Summary migrationRunSummary `json:"summary"`
}

func (a *API) getMigrationRun(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	run, err := a.store.GetMigrationRun(r.Context(), tenantID, r.PathValue("id"))
	if err != nil {
		a.writeError(w, err)
		return
	}
	view, err := a.migrationRunViewFor(r.Context(), tenantID, run.Run)
	if err == nil {
		view.RollbackPreview, err = a.migrationRollbackPreviewFor(r.Context(), tenantID, run.Run)
	}
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, view)
}

//trstctl:mutation
func (a *API) pauseMigrationRun(w http.ResponseWriter, r *http.Request) {
	a.mutateMigrationRun(w, r, r.Header.Get("Idempotency-Key"), "pause")
}

//trstctl:mutation
func (a *API) resumeMigrationRun(w http.ResponseWriter, r *http.Request) {
	a.mutateMigrationRun(w, r, r.Header.Get("Idempotency-Key"), "resume")
}

//trstctl:mutation
func (a *API) endMigrationRun(w http.ResponseWriter, r *http.Request) {
	a.mutateMigrationRun(w, r, r.Header.Get("Idempotency-Key"), "end")
}

//trstctl:mutation
func (a *API) rollbackMigrationRun(w http.ResponseWriter, r *http.Request) {
	a.mutateMigrationRun(w, r, r.Header.Get("Idempotency-Key"), "rollback")
}

func (a *API) mutateMigrationRun(w http.ResponseWriter, r *http.Request, idempotencyKey, operation string) {
	var req migrationActionRequest
	if r.Body != nil && r.ContentLength != 0 {
		if err := decodeJSON(r, &req); err != nil {
			a.writeError(w, errStatus(http.StatusBadRequest, "invalid JSON body: "+err.Error()))
			return
		}
	}
	canonical, err := json.Marshal(req)
	if err != nil {
		a.writeError(w, err)
		return
	}
	principal, err := requestPrincipalSubject(r.Context())
	if err != nil {
		a.writeError(w, err)
		return
	}
	runID := r.PathValue("id")
	binding := crypto.SHA256Hex([]byte("migration-action\x00" + principal + "\x00" + operation + "\x00" + runID + "\x00" + string(canonical)))
	a.mutateDurableBound(w, r, idempotencyKey, binding, func(ctx context.Context, tenantID string) (int, any, error) {
		// Resume can release a retained trust-gate receipt and immediately
		// publish successor issuance. Starting the run required certs:issue;
		// resuming it must not become a lower-privilege route around that gate.
		if operation == "resume" || operation == "end" {
			if err := requireMigrationIssuePermission(ctx, tenantID); err != nil {
				return 0, nil, err
			}
		}
		// C0330: an incident run is mutated through its incident routes, which
		// enforce incidents:write, the game-day check and the evidence mirror.
		held, err := a.store.GetMigrationRun(ctx, tenantID, runID)
		if err != nil {
			return 0, nil, err
		}
		if err := refuseIncidentMigrationMutation(held.Run); err != nil {
			return 0, nil, err
		}
		// A host keeps one earlier certificate. A service that a later change touched stays
		// on its certificate and the rest of the run goes back.
		var kept map[string]string
		if operation == "rollback" {
			if kept, err = a.membersTheHostCannotRestore(ctx, tenantID, held.Run); err != nil {
				return 0, nil, err
			}
		}
		updated, err := a.orch.UpdateMigrationRun(ctx, tenantID, runID,
			orchestrator.MigrationEventID(tenantID, runID, operation+":"+idempotencyKey),
			func(current migration.Run) (migration.Run, []migration.Action, error) {
				switch operation {
				case "pause":
					next, err := migration.PauseRun(current, req.Reason)
					return next, nil, err
				case "resume":
					return migration.ResumeRun(current)
				case "rollback":
					return migration.StartRollback(migration.KeepSuccessors(current, kept), time.Now().UTC())
				case "end":
					next, err := migration.EndRun(current, req.Reason)
					return next, nil, err
				default:
					return current, nil, errors.New("unsupported migration operation")
				}
			})
		if err != nil {
			refusal := errStatusFrom(http.StatusConflict, err)
			if guidance := migration.Guidance(held.Run); guidance != "" && !strings.Contains(err.Error(), "irreversible") {
				refusal.detail += ". " + guidance
			}
			return 0, nil, refusal
		}
		return http.StatusOK, updated.Run, nil
	})
}

// refuseIncidentMigrationMutation answers 409 for a run an incident drives.
func refuseIncidentMigrationMutation(run migration.Run) error {
	if run.Incident == nil {
		return nil
	}
	return errStatus(http.StatusConflict,
		"this migration run belongs to an incident fleet reissuance; pause, resume or roll it back through /api/v1/incidents/fleet-reissuance-runs/{id}/...")
}

func requireMigrationIssuePermission(ctx context.Context, tenantID string) error {
	principal, _ := ctx.Value(principalCtxKey).(authz.Principal)
	if !principal.Can(authz.CertsIssue, authz.Scope{TenantID: tenantID}) {
		return errStatus(http.StatusForbidden, "forbidden: CA migration that mints successors requires "+string(authz.CertsIssue))
	}
	return nil
}
