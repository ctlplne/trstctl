// SPDX-License-Identifier: BUSL-1.1

package api

import (
	googleuuid "github.com/google/uuid"

	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/api/problem"
	"trstctl.com/trstctl/internal/audit"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/graph"
	"trstctl.com/trstctl/internal/migration"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/servedstatus"
	"trstctl.com/trstctl/internal/store"
)

type fleetReissuanceRequest struct {
	IssuerID               string                 `json:"issuer_id"`
	ReplacementAuthorityID string                 `json:"replacement_authority_id"`
	Mode                   migration.IncidentMode `json:"mode"`
	Reason                 string                 `json:"reason"`
	Cohorts                []migrationStartWave   `json:"cohorts"`
	RollbackRef            string                 `json:"rollback_ref"`
	// For an own CA. Cohorts may be left out: the groups are then proposed, one site
	// first (first_identity_ids) and one group for each host or owner (group_by).
	GroupBy          string   `json:"group_by,omitempty"`
	FirstIdentityIDs []string `json:"first_identity_ids,omitempty"`
	ConfirmGroups    bool     `json:"confirm_groups,omitempty"`
	TrustAnchorPath  string   `json:"trust_anchor_path,omitempty"`
	// Why the run starts although a host does not trust the new CA's root yet.
	AcceptUntrustedHostsReason string `json:"accept_untrusted_hosts_reason,omitempty"`
	// Where the lists of a preview go on, as next_sites_after and the others answered.
	SitesAfter     string `json:"sites_after,omitempty"`
	UnmovableAfter string `json:"unmovable_after,omitempty"`
	TrustingAfter  string `json:"trusting_after,omitempty"`
}

var errIncidentPredecessorIssuerMismatch = errors.New("current active certificate is not signed by the compromised issuer")

type fleetReissuanceActionRequest struct {
	Reason      string `json:"reason"`
	RollbackRef string `json:"rollback_ref"`
}

// fleetReissuanceRunAction is what a step on a run may carry. Only a take-back names
// services or a group; the other routes refuse them.
type fleetReissuanceRunAction struct {
	fleetReissuanceActionRequest
	IdentityIDs []string `json:"identity_ids,omitempty"`
	Group       string   `json:"group,omitempty"`
}

type fleetReissuancePreviewResponse struct {
	Capability             string   `json:"capability"`
	Ready                  bool     `json:"ready"`
	EffectFree             bool     `json:"effect_free"`
	Blockers               []string `json:"blockers"`
	ExactTrustStoreIDs     []string `json:"exact_trust_store_ids"`
	ExactTrustHosts        []string `json:"exact_trust_hosts"`
	CandidateTrustStoreIDs []string `json:"candidate_trust_store_ids"`
	CandidateTrustHosts    []string `json:"candidate_trust_hosts"`
	AffectedIdentityIDs    []string `json:"affected_identity_ids"`
	OutsideCalls           []string `json:"outside_calls"`
	SignerCalls            int      `json:"signer_calls"`
	DurableWrites          []string `json:"durable_writes"`
	// For an own CA: what it and the CAs below it signed, and the groups of the run.
	Compromised      *fleetCAReference           `json:"compromised_ca,omitempty"`
	AuthoritiesBelow []fleetCAReference          `json:"authorities_below,omitempty"`
	Sites            []fleetCompromiseSite       `json:"sites,omitempty"`
	Unmovable        []fleetUnmovableCertificate `json:"unmovable_certificates,omitempty"`
	TrustingHosts    []string                    `json:"trusting_hosts,omitempty"`
	Cohorts          []migrationStartWave        `json:"cohorts,omitempty"`
	// Whether each host with a trust file of the old or the new CA trusts the new root.
	HostTrust  []fleetHostTrust `json:"host_trust,omitempty"`
	NewRootPEM string           `json:"new_root_pem,omitempty"`
	// Counts are complete; each list holds a first part with the key to go on from.
	Counts             *fleetCompromiseCounts `json:"counts,omitempty"`
	SitesPerRun        int                    `json:"sites_per_run,omitempty"`
	SitesLeft          int                    `json:"sites_left_for_later_runs,omitempty"`
	NextSitesAfter     string                 `json:"next_sites_after,omitempty"`
	NextUnmovableAfter string                 `json:"next_unmovable_after,omitempty"`
	NextTrustingAfter  string                 `json:"next_trusting_after,omitempty"`
}

type fleetReissuancePreparation struct {
	Run                    migration.Run
	ExactTrustStoreIDs     []string
	ExactTrustHosts        []string
	CandidateTrustStoreIDs []string
	CandidateTrustHosts    []string
	AffectedIdentityIDs    []string
	GraphImpact            json.RawMessage
	Reason                 string
	Compromised            *fleetCAReference
	AuthoritiesBelow       []fleetCAReference
	Sites                  []fleetCompromiseSite
	Unmovable              []fleetUnmovableCertificate
	TrustingHosts          []string
	Cohorts                []migrationStartWave
	HostTrust              []fleetHostTrust
	NewRootPEM             string
	Counts                 *fleetCompromiseCounts
	SitesLeft              int
	NextSitesAfter         string
	NextUnmovableAfter     string
	NextTrustingAfter      string
}

type fleetReissuanceRunResponse struct {
	ID                     string                            `json:"id"`
	TenantID               string                            `json:"tenant_id"`
	IssuerID               string                            `json:"issuer_id"`
	MigrationRunID         string                            `json:"migration_run_id,omitempty"`
	ReplacementAuthorityID string                            `json:"replacement_authority_id,omitempty"`
	Mode                   string                            `json:"mode"`
	PlanDigest             string                            `json:"plan_digest,omitempty"`
	ExactTrustStoreIDs     []string                          `json:"exact_trust_store_ids"`
	ExactTrustHosts        []string                          `json:"exact_trust_hosts"`
	CandidateTrustStoreIDs []string                          `json:"candidate_trust_store_ids"`
	CandidateTrustHosts    []string                          `json:"candidate_trust_hosts"`
	Status                 string                            `json:"status"`
	Phase                  string                            `json:"phase"`
	Reason                 string                            `json:"reason"`
	BatchSize              int                               `json:"batch_size"`
	BatchCount             int                               `json:"batch_count"`
	NextBatchIndex         int                               `json:"next_batch_index"`
	HaltedReason           string                            `json:"halted_reason,omitempty"`
	Connector              string                            `json:"connector"`
	Target                 string                            `json:"target"`
	GraphImpact            json.RawMessage                   `json:"graph_impact"`
	AffectedIdentityIDs    []string                          `json:"affected_identity_ids"`
	ReplacementIdentityIDs []string                          `json:"replacement_identity_ids"`
	RevokedIdentityIDs     []string                          `json:"revoked_identity_ids"`
	ConnectorDeliveryIDs   []string                          `json:"connector_delivery_ids"`
	Batches                []store.FleetReissuanceBatch      `json:"batches"`
	HealthGates            []store.FleetReissuanceHealthGate `json:"health_gates"`
	// D6: how many replacements are actually being served. These are the
	// numbers behind the replacement-deployment gate, exposed so an operator
	// can see WHY it reads as it does rather than having to trust the verdict.
	VerifiedReplacements int `json:"verified_replacements"`
	FailedReplacements   int `json:"failed_replacements"`
	// UnverifiedReplacements is what keeps a gate at not_evaluated. A run that
	// is 99% verified has one endpoint nobody looked at, and during an incident
	// that is exactly the endpoint worth knowing about.
	UnverifiedReplacements int `json:"unverified_replacements"`
	// A20: the graph enumeration gate's oracle. Live counts identities that
	// still hold an active certificate signed by the compromised CA; Missing
	// names the ones the run does not cover, which is what fails the gate.
	GraphEnumerationLiveIdentities     int      `json:"graph_enumeration_live_identities"`
	GraphEnumerationMissingIdentityIDs []string `json:"graph_enumeration_missing_identity_ids"`
	// A21: R1's freshness observations for the compromised issuer behind the
	// revocation publication gate.
	RevocationPublication fleetRevocationPublicationResponse `json:"revocation_publication"`
	// CanaryState is "pending", "healthy" or "failed" (epic D6). The first
	// batch gates the rest: a canary that is not being served halts the
	// remainder before it can propagate to the whole estate.
	CanaryState           string                      `json:"canary_state,omitempty"`
	CanaryDetail          string                      `json:"canary_detail,omitempty"`
	FailedTargets         []string                    `json:"failed_targets"`
	RollbackRefs          []string                    `json:"rollback_refs"`
	EvidenceBundleFormat  string                      `json:"evidence_bundle_format"`
	EvidenceBundle        string                      `json:"evidence_bundle"`
	IdempotencyKey        string                      `json:"idempotency_key"`
	CreatedBy             string                      `json:"created_by"`
	CreatedAt             time.Time                   `json:"created_at"`
	UpdatedAt             time.Time                   `json:"updated_at"`
	ReplacementIdentities []identityResponse          `json:"replacement_identities,omitempty"`
	ConnectorDeliveries   []connectorDeliveryResponse `json:"connector_deliveries,omitempty"`
	// For an own CA: each service of the run, and what a person can do next.
	Sites                []fleetRunSite `json:"sites,omitempty"`
	AwaitingConfirmation string         `json:"awaiting_confirmation,omitempty"`
	CanRevokeReplaced    bool           `json:"can_revoke_replaced,omitempty"`
	RevocationStarted    bool           `json:"revocation_started,omitempty"`
	// Anchors are the trust files of the compromised CA on the hosts. It is part of the
	// estate, which a read can leave out.
	Anchors []fleetAnchorFile `json:"anchors,omitempty"`

	skipEstate bool
}

// fleetRevocationPublicationResponse explains the revocation publication gate.
type fleetRevocationPublicationResponse struct {
	Observed    bool `json:"observed"`
	Fresh       int  `json:"fresh"`
	Expiring    int  `json:"expiring"`
	Stale       int  `json:"stale"`
	Unreachable int  `json:"unreachable"`
	Current     bool `json:"current"`
}

type fleetReissuanceEvidenceResponse struct {
	RunID                string    `json:"run_id"`
	EvidenceBundleFormat string    `json:"evidence_bundle_format"`
	EvidenceBundle       string    `json:"evidence_bundle"`
	RollbackRefs         []string  `json:"rollback_refs"`
	FailedTargets        []string  `json:"failed_targets"`
	ExportedAt           time.Time `json:"exported_at"`
}

func toFleetReissuanceRunResponse(r store.IncidentFleetReissuanceRun) fleetReissuanceRunResponse {
	graphImpact := r.GraphImpact
	if len(graphImpact) == 0 {
		graphImpact = json.RawMessage("{}")
	}
	if r.AffectedIdentityIDs == nil {
		r.AffectedIdentityIDs = []string{}
	}
	if r.ExactTrustStoreIDs == nil {
		r.ExactTrustStoreIDs = []string{}
	}
	if r.ExactTrustHosts == nil {
		r.ExactTrustHosts = []string{}
	}
	if r.CandidateTrustStoreIDs == nil {
		r.CandidateTrustStoreIDs = []string{}
	}
	if r.CandidateTrustHosts == nil {
		r.CandidateTrustHosts = []string{}
	}
	if r.ReplacementIdentityIDs == nil {
		r.ReplacementIdentityIDs = []string{}
	}
	if r.RevokedIdentityIDs == nil {
		r.RevokedIdentityIDs = []string{}
	}
	if r.ConnectorDeliveryIDs == nil {
		r.ConnectorDeliveryIDs = []string{}
	}
	if r.Batches == nil {
		r.Batches = []store.FleetReissuanceBatch{}
	}
	if r.HealthGates == nil {
		r.HealthGates = []store.FleetReissuanceHealthGate{}
	}
	if r.FailedTargets == nil {
		r.FailedTargets = []string{}
	}
	if r.RollbackRefs == nil {
		r.RollbackRefs = []string{}
	}
	return fleetReissuanceRunResponse{
		ID: r.ID, TenantID: r.TenantID, IssuerID: r.IssuerID,
		MigrationRunID: r.MigrationRunID, ReplacementAuthorityID: r.ReplacementAuthorityID,
		Mode: r.Mode, PlanDigest: r.PlanDigest,
		ExactTrustStoreIDs: r.ExactTrustStoreIDs, ExactTrustHosts: r.ExactTrustHosts,
		CandidateTrustStoreIDs: r.CandidateTrustStoreIDs, CandidateTrustHosts: r.CandidateTrustHosts,
		Status: r.Status, Phase: r.Phase, Reason: r.Reason, BatchSize: r.BatchSize,
		NextBatchIndex: r.NextBatchIndex, HaltedReason: r.HaltedReason,
		BatchCount: len(r.Batches), Connector: r.Connector, Target: r.Target,
		GraphImpact: graphImpact, AffectedIdentityIDs: r.AffectedIdentityIDs,
		ReplacementIdentityIDs: r.ReplacementIdentityIDs, RevokedIdentityIDs: r.RevokedIdentityIDs,
		ConnectorDeliveryIDs: r.ConnectorDeliveryIDs, Batches: r.Batches, HealthGates: r.HealthGates,
		FailedTargets: r.FailedTargets, RollbackRefs: r.RollbackRefs,
		EvidenceBundleFormat: r.EvidenceBundleFormat, EvidenceBundle: r.EvidenceBundle,
		IdempotencyKey: r.IdempotencyKey, CreatedBy: r.CreatedBy,
		CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt,
	}
}

// previewFleetReissuance uses the same read-only preparation as Start. The
// returned plan contains public identifiers and blocker text, never the frozen
// target configuration, certificate bytes, or a credential. Start checks again
// under its own idempotency key because the estate can change after review.
func (a *API) previewFleetReissuance(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	var req fleetReissuanceRequest
	if err := decodeJSON(r, &req); err != nil {
		a.writeError(w, errStatus(http.StatusBadRequest, "invalid JSON body: "+err.Error()))
		return
	}
	canonical, err := json.Marshal(req)
	if err != nil {
		a.writeError(w, err)
		return
	}
	plan, err := a.prepareFleetReissuance(r.Context(), tenantID,
		"preview:"+crypto.SHA256Hex(canonical), req)
	response := fleetReissuancePreviewResponse{
		Capability: "F32", Ready: err == nil, EffectFree: true,
		Blockers: []string{}, ExactTrustStoreIDs: plan.ExactTrustStoreIDs,
		ExactTrustHosts: plan.ExactTrustHosts, CandidateTrustStoreIDs: plan.CandidateTrustStoreIDs,
		CandidateTrustHosts: plan.CandidateTrustHosts, AffectedIdentityIDs: plan.AffectedIdentityIDs,
		OutsideCalls: []string{}, SignerCalls: 0, DurableWrites: []string{},
		Compromised: plan.Compromised, AuthoritiesBelow: plan.AuthoritiesBelow, Sites: plan.Sites,
		Unmovable: plan.Unmovable, TrustingHosts: plan.TrustingHosts, Cohorts: plan.Cohorts,
		HostTrust: plan.HostTrust, NewRootPEM: plan.NewRootPEM,
		Counts: plan.Counts, SitesLeft: plan.SitesLeft, NextSitesAfter: plan.NextSitesAfter,
		NextUnmovableAfter: plan.NextUnmovableAfter, NextTrustingAfter: plan.NextTrustingAfter,
	}
	if plan.Counts != nil {
		response.SitesPerRun = maxFleetRunSites
	}
	if err != nil {
		var apiErr *apiError
		if errors.As(err, &apiErr) && apiErr.status == http.StatusForbidden {
			a.writeError(w, err)
			return
		}
		blocker, ok := fleetPreviewBlocker(err)
		if !ok {
			// C0331: datastore, graph and other internal failures are not
			// blockers; they answer through the redacted error path.
			a.writeError(w, err)
			return
		}
		response.Blockers = append(response.Blockers, blocker)
	}
	if response.ExactTrustStoreIDs == nil {
		response.ExactTrustStoreIDs = []string{}
	}
	if response.ExactTrustHosts == nil {
		response.ExactTrustHosts = []string{}
	}
	if response.CandidateTrustStoreIDs == nil {
		response.CandidateTrustStoreIDs = []string{}
	}
	if response.CandidateTrustHosts == nil {
		response.CandidateTrustHosts = []string{}
	}
	if response.AffectedIdentityIDs == nil {
		response.AffectedIdentityIDs = []string{}
	}
	a.writeJSON(w, http.StatusOK, response)
}

// fleetPreviewBlocker returns the text a preview shows for err and whether err
// is a client-facing refusal at all: a handler 4xx or a missing record.
func fleetPreviewBlocker(err error) (string, bool) {
	var apiErr *apiError
	switch {
	case errors.As(err, &apiErr) && apiErr.status >= 400 && apiErr.status < 500:
		return apiErr.detail, true
	case store.IsNotFound(err):
		return "the issuer or replacement authority was not found", true
	}
	return "", false
}

// prepareFleetReissuance reads the current tenant estate and validates the
// executable H2 plan without appending an event, queuing a job, or signing.
// Returning the partial public scope lets preview explain an H1 blocker.
func (a *API) prepareFleetReissuance(ctx context.Context, tenantID, idempotencyKey string, req fleetReissuanceRequest) (fleetReissuancePreparation, error) {
	var plan fleetReissuancePreparation
	req.IssuerID = strings.TrimSpace(req.IssuerID)
	req.ReplacementAuthorityID = strings.TrimSpace(req.ReplacementAuthorityID)
	if req.IssuerID == "" || req.ReplacementAuthorityID == "" {
		return plan, errStatus(http.StatusBadRequest, "issuer_id and replacement_authority_id are required")
	}
	if req.Mode != migration.IncidentModeLive && req.Mode != migration.IncidentModeGameDay {
		return plan, errStatus(http.StatusBadRequest, "mode must be live or game_day")
	}
	for field, id := range map[string]string{"issuer_id": req.IssuerID, "replacement_authority_id": req.ReplacementAuthorityID} {
		if _, err := googleuuid.Parse(id); err != nil {
			return plan, errStatus(http.StatusBadRequest, field+" must be a UUID")
		}
	}
	principal, _ := ctx.Value(principalCtxKey).(authz.Principal)
	if !principal.Can(authz.CertsIssue, authz.Scope{TenantID: tenantID}) {
		return plan, errStatus(http.StatusForbidden, "forbidden: fleet reissuance that mints replacements requires "+string(authz.CertsIssue))
	}
	if req.Mode == migration.IncidentModeGameDay && !principal.Can(authz.IncidentsGameDay, authz.Scope{TenantID: tenantID}) {
		return plan, errStatus(http.StatusForbidden, "forbidden: incident rehearsal requires "+string(authz.IncidentsGameDay))
	}
	plan.Reason = firstNonEmpty(strings.TrimSpace(req.Reason), "verified compromised issuer fleet reissuance")
	if accepted := strings.TrimSpace(req.AcceptUntrustedHostsReason); accepted != "" {
		plan.Reason += "; started with hosts that do not trust the new root: " + accepted
	}
	ca, own, err := a.compromisedAuthority(ctx, tenantID, req.IssuerID)
	if err != nil {
		return plan, err
	}
	if own {
		return plan, a.prepareAuthorityReissuance(ctx, tenantID, idempotencyKey, req, ca, &plan)
	}
	if len(req.Cohorts) == 0 {
		return plan, errStatus(http.StatusBadRequest, "at least one cohort is required")
	}
	if waitsForConfirmation(req.Cohorts) {
		return plan, errStatus(http.StatusBadRequest, "confirm holds a group of an own CA's run only")
	}
	compromisedIssuer, err := a.store.GetIssuer(ctx, tenantID, req.IssuerID)
	if err != nil {
		return plan, err
	}
	if compromisedIssuer.Kind != store.IssuerX509CA || len(compromisedIssuer.Chain) == 0 {
		return plan, errStatus(http.StatusConflict, "compromised issuer has no X.509 CA chain")
	}
	compromisedCADER, err := certinfo.LeafDER([]byte(compromisedIssuer.Chain[0]))
	if err != nil {
		return plan, errStatus(http.StatusConflict, "compromised issuer has an invalid public CA certificate")
	}
	g, err := graph.BuildWith(ctx, a.store, tenantID, a.graphOptions(tenantID, graph.BuildOptions{}))
	if err != nil {
		return plan, err
	}
	issuerNodeID := "iss:" + req.IssuerID
	if _, ok := g.Node(issuerNodeID); !ok {
		return plan, errStatus(http.StatusNotFound, "graph node not found for compromised issuer")
	}
	exactStores, exactHosts := g.TrustStoresForIssuer(issuerNodeID)
	candidateStores, candidateHosts := g.TrustCandidatesForIssuer(issuerNodeID)
	plan.ExactTrustStoreIDs, plan.ExactTrustHosts = graphNodeIDs(exactStores), graphNodeNames(exactHosts)
	plan.CandidateTrustStoreIDs, plan.CandidateTrustHosts = graphNodeIDs(candidateStores), graphNodeNames(candidateHosts)
	if len(exactStores) == 0 || len(exactHosts) == 0 {
		return plan, errStatus(http.StatusConflict, "incident execution requires at least one exact certificate/SPKI trust-store relationship and host")
	}
	candidates, err := a.store.ListRevocableIdentitiesByIssuer(ctx, tenantID, req.IssuerID)
	if err != nil {
		return plan, err
	}
	for _, identity := range candidates {
		active, err := a.store.ListActiveIssuedCertificatesForIdentity(ctx, tenantID, identity.OwnerID, identity.Name)
		if err != nil {
			return plan, err
		}
		if len(active) > 1 {
			return plan, errStatus(http.StatusConflict, "incident identity has more than one active internally issued certificate")
		}
		if len(active) == 0 {
			continue
		}
		if _, err := certinfo.Inspect(active[0].CertificateDER); err != nil {
			return plan, errStatus(http.StatusConflict, "incident active certificate cannot be parsed")
		}
		if crypto.VerifyLeafSignedByCA(active[0].CertificateDER, compromisedCADER) != nil {
			continue // A historical issuer edge cannot expand the live blast radius.
		}
		plan.AffectedIdentityIDs = append(plan.AffectedIdentityIDs, identity.ID)
	}
	if len(plan.AffectedIdentityIDs) == 0 {
		return plan, errStatusFrom(http.StatusConflict, errIncidentPredecessorIssuerMismatch)
	}
	plan.GraphImpact, err = json.Marshal(g.BlastRadius(issuerNodeID))
	if err != nil {
		return plan, err
	}
	var gated []migrationGatedMember
	plan.Run, gated, err = a.buildMigrationRun(ctx, tenantID, idempotencyKey, migrationStartRequest{
		PlanID: "incident:" + req.IssuerID, NewAuthorityID: req.ReplacementAuthorityID, Waves: req.Cohorts,
	})
	if err != nil {
		return plan, errStatusFrom(http.StatusBadRequest, err)
	}
	if len(gated) > 0 {
		// Incident reissuance has no start approval of its own yet; a cohort
		// member under an approval-required profile is refused rather than
		// issued without the control (A40 covers planned migrations).
		return plan, errStatus(http.StatusConflict, "incident cohort member "+gated[0].IdentityID+" issues under an approval-required certificate profile; incident fleet reissuance cannot carry that approval yet")
	}
	if err := a.bindIncidentMigrationMembers(ctx, tenantID, plan.ExactTrustHosts, compromisedCADER, &plan.Run); err != nil {
		if errors.Is(err, errIncidentPredecessorIssuerMismatch) {
			return plan, errStatusFrom(http.StatusConflict, err)
		}
		return plan, errStatusFrom(http.StatusBadRequest, err)
	}
	plan.Run.Incident = &migration.IncidentPlan{
		Mode: req.Mode, CompromisedIssuerID: req.IssuerID,
		ReplacementAuthorityID: req.ReplacementAuthorityID,
		ExactTrustStoreIDs:     plan.ExactTrustStoreIDs, ExactTrustHosts: plan.ExactTrustHosts,
		AffectedIdentityIDs: plan.AffectedIdentityIDs,
	}
	if err := migration.ValidateExecutableRunForStart(plan.Run); err != nil {
		return plan, errStatusFrom(http.StatusBadRequest, err)
	}
	return plan, nil
}

//trstctl:mutation
func (a *API) startFleetReissuance(w http.ResponseWriter, r *http.Request) {
	var req fleetReissuanceRequest
	if err := decodeJSON(r, &req); err != nil {
		a.writeError(w, errStatus(http.StatusBadRequest, "invalid JSON body: "+err.Error()))
		return
	}
	canonical, err := json.Marshal(req)
	if err != nil {
		a.writeError(w, err)
		return
	}
	principalSubject, err := requestPrincipalSubject(r.Context())
	if err != nil {
		a.writeError(w, err)
		return
	}
	binding := crypto.SHA256Hex([]byte("incident-fleet-start\x00" + principalSubject + "\x00" + string(canonical)))
	idempotencyKey := r.Header.Get("Idempotency-Key")
	// Preserve the normalized identifiers in the event as well as the
	// preparation. The request digest above still binds the caller's exact body.
	req.IssuerID = strings.TrimSpace(req.IssuerID)
	req.ReplacementAuthorityID = strings.TrimSpace(req.ReplacementAuthorityID)
	a.mutateDurableBound(w, r, idempotencyKey, binding, func(ctx context.Context, tenantID string) (int, any, error) {
		prepared, err := a.prepareFleetReissuance(ctx, tenantID, idempotencyKey, req)
		if err != nil {
			return 0, nil, err
		}
		run := prepared.Run
		exactStoreIDs, exactHostIDs := prepared.ExactTrustStoreIDs, prepared.ExactTrustHosts
		candidateStoreIDs, candidateHostIDs := prepared.CandidateTrustStoreIDs, prepared.CandidateTrustHosts
		affectedIDs := prepared.AffectedIdentityIDs
		impactJSON := prepared.GraphImpact
		reason := prepared.Reason
		principal, _ := ctx.Value(principalCtxKey).(authz.Principal)
		planBytes, err := json.Marshal(run)
		if err != nil {
			return 0, nil, err
		}
		planDigest := crypto.SHA256Hex(planBytes)
		started, actions, err := migration.StartRun(run)
		if err != nil {
			return 0, nil, errStatusFrom(http.StatusBadRequest, err)
		}

		rollbackRef := strings.TrimSpace(req.RollbackRef)
		if rollbackRef == "" {
			rollbackRef = "H2 automatically restores the failed cohort before any predecessor revocation"
		}
		rollbackRefs := []string{"run:" + run.ID, "issuer:" + req.IssuerID, rollbackRef}
		for _, identityID := range affectedIDs {
			rollbackRefs = append(rollbackRefs, "identity:"+identityID)
		}
		incident := store.IncidentFleetReissuanceRun{
			ID: run.ID, IssuerID: req.IssuerID, MigrationRunID: run.ID,
			ReplacementAuthorityID: req.ReplacementAuthorityID, Mode: string(req.Mode), PlanDigest: planDigest,
			ExactTrustStoreIDs: exactStoreIDs, ExactTrustHosts: exactHostIDs,
			CandidateTrustStoreIDs: candidateStoreIDs, CandidateTrustHosts: candidateHostIDs,
			Status: "planned", Phase: "plan_persisted_before_estate_work", Reason: reason,
			BatchSize: largestIncidentCohort(started.Waves), GraphImpact: impactJSON,
			AffectedIdentityIDs: affectedIDs, Batches: incidentBatches(started),
			HealthGates: incidentHealthGates(started), NextBatchIndex: 1, RollbackRefs: rollbackRefs,
			IdempotencyKey: idempotencyKey, CreatedBy: principal.Subject,
		}
		// This event/projection is deliberately first. If the process dies after
		// it, a retry sees the same immutable digest. Only the following H2 event
		// may atomically publish trust-distribution intents.
		planned, err := a.orch.RecordIncidentFleetReissuanceWithEventID(ctx, tenantID,
			orchestrator.MigrationEventID(tenantID, incident.ID, "incident-plan"), incident)
		if err != nil {
			return 0, nil, err
		}
		incident.CreatedAt = planned.CreatedAt
		recorded, err := a.orch.RecordMigrationRun(ctx, tenantID,
			orchestrator.MigrationEventID(tenantID, started.ID, "start"), started, actions)
		if err != nil {
			return 0, nil, err
		}
		applyMigrationRunToIncident(&incident, recorded.Run)
		incident, err = a.orch.RecordIncidentFleetReissuanceWithEventID(ctx, tenantID,
			orchestrator.MigrationEventID(tenantID, incident.ID,
				fmt.Sprintf("incident-mirror:%d", recorded.LastEventSequence)), incident)
		if err != nil {
			return 0, nil, err
		}
		resp := toFleetReissuanceRunResponse(incident)
		a.hydrateFleetReissuanceResponse(ctx, tenantID, &resp)
		return http.StatusCreated, resp, nil
	})
}

func (a *API) listFleetReissuanceRuns(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	limit, after, err := a.pageParams(r)
	if err != nil {
		a.writeError(w, errStatusFrom(http.StatusBadRequest, err))
		return
	}
	issuerID := r.URL.Query().Get("issuer_id")
	rows, err := a.store.ListIncidentFleetReissuanceRunsPage(r.Context(), tenantID, issuerID, after, limit)
	if err != nil {
		a.writeError(w, err)
		return
	}
	items := make([]fleetReissuanceRunResponse, 0, len(rows))
	for _, row := range rows {
		items = append(items, toFleetReissuanceRunResponse(row))
	}
	next := ""
	if len(rows) == limit {
		next = encodeCursor(rows[len(rows)-1].ID)
	}
	a.writeJSON(w, http.StatusOK, listResponse{Items: items, NextCursor: next})
}

func (a *API) getFleetReissuanceRun(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	run, err := a.store.GetIncidentFleetReissuanceRun(r.Context(), tenantID, r.PathValue("id"))
	if err != nil {
		a.writeError(w, err)
		return
	}
	resp := toFleetReissuanceRunResponse(run)
	// A page that follows the run asks for the run alone: reading what the CA signed
	// verifies every certificate and is for when something changed.
	resp.skipEstate = r.URL.Query().Get("estate") == "false"
	// C0332: hydration re-enumerates the issuer's estate. One tenant holds at
	// most two such reads at once, and each has a deadline.
	release, ok := a.fleetHydration.acquire(tenantID)
	if !ok {
		w.Header().Set("Retry-After", "1")
		a.writeProblem(w, problem.New(http.StatusServiceUnavailable, "this tenant is already reading fleet reissuance runs; retry shortly"))
		return
	}
	defer release()
	hydrateCtx, cancel := context.WithTimeout(r.Context(), fleetHydrationDeadline)
	defer cancel()
	a.hydrateFleetReissuanceResponse(hydrateCtx, tenantID, &resp)
	a.writeJSON(w, http.StatusOK, resp)
}

//trstctl:mutation
func (a *API) pauseFleetReissuance(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, idempotencyKey, a.fleetReissuanceStateMutation(r, idempotencyKey, "paused", "operator_paused"))
}

//trstctl:mutation
func (a *API) resumeFleetReissuance(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, idempotencyKey, a.fleetReissuanceStateMutation(r, idempotencyKey, "running", "batch_resumed"))
}

const (
	fleetStatusTakeBack = "take_back"
	fleetStatusRevoke   = "revoke_replaced"

	fleetStatusRemoveAnchors = "remove_anchors"
)

// removeFleetReissuanceAnchors has the hosts remove the trust files of the compromised CA
// that trstctl wrote and that nothing there needs any more.
//
//trstctl:mutation
func (a *API) removeFleetReissuanceAnchors(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, idempotencyKey, a.fleetReissuanceStateMutation(r, idempotencyKey, fleetStatusRemoveAnchors, "removing_anchors"))
}

// takeBackFleetReissuance puts chosen services of a run on the certificate they had before,
// while the rest stays on the new one.
//
//trstctl:mutation
func (a *API) takeBackFleetReissuance(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, idempotencyKey, a.fleetReissuanceStateMutation(r, idempotencyKey, fleetStatusTakeBack, "taking_back"))
}

// revokeReplacedFleetReissuance revokes the certificates that the run replaced. Nothing in
// the run can go back after it.
//
//trstctl:mutation
func (a *API) revokeReplacedFleetReissuance(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, idempotencyKey, a.fleetReissuanceStateMutation(r, idempotencyKey, fleetStatusRevoke, "revoking_replaced"))
}

//trstctl:mutation
func (a *API) rollbackFleetReissuance(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, idempotencyKey, a.fleetReissuanceStateMutation(r, idempotencyKey, "rollback_recorded", "rollback_evidence_recorded"))
}

func (a *API) fleetReissuanceStateMutation(r *http.Request, idempotencyKey, status, phase string) func(context.Context, string) (int, any, error) {
	runID := r.PathValue("id")
	return func(ctx context.Context, tenantID string) (int, any, error) {
		var req fleetReissuanceRunAction
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		if status != fleetStatusTakeBack && (len(req.IdentityIDs) > 0 || req.Group != "") {
			return 0, nil, errStatus(http.StatusBadRequest, "only take-back names services or a group")
		}
		run, err := a.store.GetIncidentFleetReissuanceRun(ctx, tenantID, runID)
		if err != nil {
			return 0, nil, err
		}
		// C0333: resuming mints successors on both lanes, so it needs
		// certs:issue whether or not the run is migration-backed.
		if status == "running" || status == fleetStatusTakeBack {
			if err := requireMigrationIssuePermission(ctx, tenantID); err != nil {
				return 0, nil, err
			}
			if err := requireFleetRunResumable(run); status == "running" && err != nil {
				return 0, nil, err
			}
		}
		if run.MigrationRunID != "" {
			principal, _ := ctx.Value(principalCtxKey).(authz.Principal)
			if run.Mode == string(migration.IncidentModeGameDay) &&
				!principal.Can(authz.IncidentsGameDay, authz.Scope{TenantID: tenantID}) {
				return 0, nil, errStatus(http.StatusForbidden, "forbidden: incident rehearsal requires "+string(authz.IncidentsGameDay))
			}
			operation := "pause"
			switch status {
			case "running":
				operation = "resume"
			case "rollback_recorded":
				operation = "rollback"
			case fleetStatusTakeBack:
				operation = "take-back"
			case fleetStatusRevoke:
				operation = "revoke-replaced"
			case fleetStatusRemoveAnchors:
				operation = "remove-anchors"
			}
			var removals []migration.AnchorRemoval
			if operation == "remove-anchors" {
				held, err := a.store.GetMigrationRun(ctx, tenantID, run.MigrationRunID)
				if err != nil {
					return 0, nil, err
				}
				if err := a.requireAgentJobKind("trust.distribute", "removing a trust file from a host"); err != nil {
					return 0, nil, err
				}
				if removals, err = a.removableAnchors(ctx, tenantID, held.Run); err != nil {
					return 0, nil, err
				}
			}
			var takeBack []string
			var kept map[string]string
			if operation == "rollback" || operation == "take-back" {
				held, err := a.store.GetMigrationRun(ctx, tenantID, run.MigrationRunID)
				if err != nil {
					return 0, nil, err
				}
				if operation == "take-back" {
					takeBack, err = a.takeBackRun(ctx, tenantID, held.Run, fleetTakeBackRequest{
						IdentityIDs: req.IdentityIDs, Group: strings.TrimSpace(req.Group)})
				} else if err = a.refuseGoingBackAfterCARevocation(ctx, tenantID, held.Run); err == nil &&
					held.Run.Incident != nil && held.Run.Incident.RevocationOnCommand {
					kept, err = a.membersTheHostCannotRestore(ctx, tenantID, held.Run)
				}
				if err != nil {
					return 0, nil, err
				}
			}
			updatedMigration, err := a.orch.UpdateMigrationRun(ctx, tenantID, run.MigrationRunID,
				orchestrator.MigrationEventID(tenantID, run.MigrationRunID, "incident-"+operation+":"+idempotencyKey),
				func(current migration.Run) (migration.Run, []migration.Action, error) {
					switch operation {
					case "pause":
						next, pauseErr := migration.PauseRun(current, req.Reason)
						return next, nil, pauseErr
					case "resume":
						return migration.ResumeRun(current)
					case "rollback":
						return migration.StartRollback(migration.KeepSuccessors(current, kept), time.Now().UTC())
					case "take-back":
						return migration.StartTakeBack(current, takeBack)
					case "revoke-replaced":
						return migration.StartRevocation(current)
					case "remove-anchors":
						return migration.StartAnchorRemoval(current, removals)
					default:
						return current, nil, errors.New("unsupported incident migration operation")
					}
				})
			if err != nil {
				return 0, nil, errStatusFrom(http.StatusConflict, err)
			}
			applyMigrationRunToIncident(&run, updatedMigration.Run)
			if reason := strings.TrimSpace(req.Reason); reason != "" {
				run.Reason += "; " + operation + ": " + reason
			}
			if rollbackRef := strings.TrimSpace(req.RollbackRef); rollbackRef != "" {
				run.RollbackRefs = append(run.RollbackRefs, rollbackRef)
			}
			run.IdempotencyKey = idempotencyKey
			if err := a.sealTerminalIncidentEvidence(ctx, tenantID, updatedMigration.Run, &run); err != nil {
				return 0, nil, err
			}
			updated, err := a.orch.RecordIncidentFleetReissuanceWithEventID(ctx, tenantID,
				orchestrator.MigrationEventID(tenantID, run.ID,
					fmt.Sprintf("incident-mirror:%d", updatedMigration.LastEventSequence)), run)
			if err != nil {
				return 0, nil, err
			}
			resp := toFleetReissuanceRunResponse(updated)
			a.hydrateFleetReissuanceResponse(ctx, tenantID, &resp)
			return http.StatusOK, resp, nil
		}
		if status == fleetStatusTakeBack || status == fleetStatusRevoke || status == fleetStatusRemoveAnchors {
			return 0, nil, errStatus(http.StatusConflict, "this run has no groups to take back and revokes each batch by itself")
		}
		run.Status = status
		run.Phase = phase
		if status == "running" {
			if run.NextBatchIndex <= 0 || run.NextBatchIndex > len(run.Batches) {
				return 0, nil, errStatus(http.StatusConflict, "fleet reissuance has no paused or halted batch to resume")
			}
			run.HaltedReason = ""
			for i := range run.Batches {
				switch {
				case run.Batches[i].Index == run.NextBatchIndex:
					run.Batches[i].Status = servedstatus.FleetBatchQueued
					run.Batches[i].HealthGate = servedstatus.FleetGateNotEvaluated
				case run.Batches[i].Index > run.NextBatchIndex && run.Batches[i].Status == servedstatus.FleetBatchHalted:
					run.Batches[i].Status = servedstatus.FleetBatchPlanned
				}
			}
		}
		if reason := strings.TrimSpace(req.Reason); reason != "" {
			run.Reason = run.Reason + "; " + phase + ": " + reason
		}
		if rollbackRef := strings.TrimSpace(req.RollbackRef); rollbackRef != "" {
			run.RollbackRefs = append(run.RollbackRefs, rollbackRef)
		}
		run.IdempotencyKey = idempotencyKey
		var updated store.IncidentFleetReissuanceRun
		if status == "running" {
			updated, err = a.orch.RecordIncidentFleetReissuanceAndEnqueueBatch(ctx, tenantID, run, run.NextBatchIndex)
		} else {
			updated, err = a.orch.RecordIncidentFleetReissuance(ctx, tenantID, run)
		}
		if err != nil {
			return 0, nil, err
		}
		resp := toFleetReissuanceRunResponse(updated)
		a.hydrateFleetReissuanceResponse(ctx, tenantID, &resp)
		return http.StatusOK, resp, nil
	}
}

// requireFleetRunResumable refuses to resume a legacy-lane run that already
// finished or is already running. A migration-backed run's own state machine
// refuses its invalid transitions.
func requireFleetRunResumable(run store.IncidentFleetReissuanceRun) error {
	if run.MigrationRunID != "" {
		return nil
	}
	switch run.Status {
	case "running", "executed", "rolled_back", "rollback_recorded":
		return errStatus(http.StatusConflict, "fleet reissuance is "+run.Status+" and cannot be resumed")
	}
	return nil
}

func (a *API) exportFleetReissuanceEvidence(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	run, err := a.store.GetIncidentFleetReissuanceRun(r.Context(), tenantID, r.PathValue("id"))
	if err != nil {
		a.writeError(w, err)
		return
	}
	if err := a.exportLedRunEvidence(r.Context(), tenantID, &run); err != nil {
		a.writeError(w, err)
		return
	}
	if run.MigrationRunID != "" && (run.EvidenceBundleFormat != "jws" || strings.TrimSpace(run.EvidenceBundle) == "") {
		a.writeError(w, errStatus(http.StatusConflict, "incident evidence is sealed only after verified completion or completed rollback"))
		return
	}
	a.writeJSON(w, http.StatusOK, fleetReissuanceEvidenceResponse{
		RunID: run.ID, EvidenceBundleFormat: run.EvidenceBundleFormat,
		EvidenceBundle: run.EvidenceBundle, RollbackRefs: run.RollbackRefs,
		FailedTargets: run.FailedTargets, ExportedAt: run.UpdatedAt,
	})
}

// exportLedRunEvidence signs the evidence of a finished run that a person leads: after its
// replaced certificates were revoked, or after a full rollback.
func (a *API) exportLedRunEvidence(ctx context.Context, tenantID string, incident *store.IncidentFleetReissuanceRun) error {
	if incident.MigrationRunID == "" || a.audit == nil || incident.EvidenceBundle != "" {
		return nil
	}
	held, err := a.store.GetMigrationRun(ctx, tenantID, incident.MigrationRunID)
	if err != nil {
		return err
	}
	run := held.Run
	finished := run.Status == migration.RunRolledBack || (run.Status == migration.RunComplete && !replacedStillValid(run))
	if !ledByPerson(run) || !finished {
		return nil
	}
	bundle, err := a.audit.Export(ctx, audit.Query{TenantID: tenantID, Contains: run.ID})
	if err != nil {
		return err
	}
	incident.EvidenceBundleFormat, incident.EvidenceBundle = "jws", bundle
	return nil
}

func graphNodeIDs(nodes []graph.Node) []string {
	out := make([]string, 0, len(nodes))
	for _, node := range nodes {
		out = append(out, node.ID)
	}
	return out
}

func graphNodeNames(nodes []graph.Node) []string {
	out := make([]string, 0, len(nodes))
	for _, node := range nodes {
		out = append(out, node.Name)
	}
	return out
}

// bindIncidentMigrationMembers adds the incident-only immutable facts H2 does
// not require for an ordinary CA rollover: the exact old revocation authority,
// the H1-observed host that owns the trust relationship, and the frozen
// environment used by the game-day production fence.
func (a *API) bindIncidentMigrationMembers(ctx context.Context, tenantID string, exactHosts []string, compromisedCADER []byte, run *migration.Run) error {
	if a.store == nil || run == nil {
		return errors.New("incident migration execution is not configured")
	}
	hosts := make(map[string]bool, len(exactHosts))
	for _, host := range exactHosts {
		hosts[strings.ToLower(strings.TrimSpace(host))] = true
	}
	for waveIndex := range run.Waves {
		for memberIndex := range run.Waves[waveIndex].Members {
			member := &run.Waves[waveIndex].Members[memberIndex]
			agent, err := a.store.GetAgent(ctx, tenantID, member.Binding.RequiredAgentID)
			if err != nil || !hosts[strings.ToLower(strings.TrimSpace(agent.Name))] {
				return errors.New("each incident cohort agent must be an exact H1 trust host for the compromised issuer")
			}
			cert, err := a.store.GetCertificate(ctx, tenantID, member.Binding.PredecessorCertificateID)
			if err != nil {
				return errors.New("incident predecessor certificate is no longer inventoried")
			}
			// The identity's issuer edge is historical after an H2 migration.
			// Check the active certificate's signature against the reviewed
			// issuer CA (the first certificate, not a shared parent in its
			// chain), or a second run could revoke a replacement signed by a
			// different authority while calling it a compromised predecessor.
			if crypto.VerifyLeafSignedByCA(cert.CertificateDER, compromisedCADER) != nil {
				return errIncidentPredecessorIssuerMismatch
			}
			caID, err := a.store.ExactIssuedCertificateAuthority(ctx, tenantID, cert.Serial)
			if err != nil {
				return errors.New("incident predecessor does not resolve to exactly one internal revocation authority")
			}
			identity, err := a.store.GetIdentity(ctx, tenantID, member.IdentityID)
			if err != nil {
				return errors.New("incident cohort identity is no longer inventoried")
			}
			owner, err := a.store.GetOwner(ctx, tenantID, identity.OwnerID)
			if err != nil {
				return errors.New("incident cohort identity has no readable owner environment")
			}
			ownerEnvironment := strings.ToLower(strings.TrimSpace(owner.Environment))
			targetEnvironment := incidentTargetEnvironment(member.Binding.TargetConfig)
			if ownerEnvironment != "" && targetEnvironment != "" && ownerEnvironment != targetEnvironment {
				return errors.New("incident cohort owner and deployment target environments conflict")
			}
			environment := ownerEnvironment
			if targetEnvironment != "" {
				environment = targetEnvironment
			}
			member.Binding.PredecessorCAID = caID
			member.Binding.Environment = environment
		}
	}
	return nil
}

func incidentTargetEnvironment(raw json.RawMessage) string {
	var cfg map[string]any
	if json.Unmarshal(raw, &cfg) != nil {
		return ""
	}
	for _, key := range []string{"environment", "env"} {
		if value, ok := cfg[key].(string); ok && strings.TrimSpace(value) != "" {
			return strings.ToLower(strings.TrimSpace(value))
		}
	}
	return ""
}

func largestIncidentCohort(waves []migration.RunWave) int {
	largest := 0
	for _, wave := range waves {
		if len(wave.Members) > largest {
			largest = len(wave.Members)
		}
	}
	return largest
}

func incidentBatches(run migration.Run) []store.FleetReissuanceBatch {
	batches := make([]store.FleetReissuanceBatch, 0, len(run.Waves))
	for index, wave := range run.Waves {
		batch := store.FleetReissuanceBatch{
			Index: index + 1, Status: servedstatus.FleetBatchPlanned,
			HealthGate: servedstatus.FleetGateNotEvaluated,
		}
		if wave.Started {
			batch.Status = servedstatus.FleetBatchWaitingVerification
		}
		if wave.Phase == migration.PhaseComplete {
			batch.Status = servedstatus.FleetBatchExecuted
			batch.HealthGate = servedstatus.FleetGatePassed
		}
		if wave.Phase == migration.PhaseRolledBack || strings.TrimSpace(wave.HaltReason) != "" {
			batch.Status = servedstatus.FleetBatchFailed
			batch.HealthGate = servedstatus.FleetGateFailed
		}
		for _, member := range wave.Members {
			batch.IdentityIDs = append(batch.IdentityIDs, member.IdentityID)
		}
		batches = append(batches, batch)
	}
	return batches
}

func incidentHealthGates(run migration.Run) []store.FleetReissuanceHealthGate {
	trust, live, revoked := servedstatus.FleetGatePassed, servedstatus.FleetGatePassed, servedstatus.FleetGatePassed
	for _, wave := range run.Waves {
		for _, member := range wave.Members {
			trust = incidentVerdictGate(trust, member.TrustVerdict)
			live = incidentVerdictGate(live, member.SuccessorVerdict)
			revoked = incidentVerdictGate(revoked, member.RevocationVerdict)
		}
	}
	return []store.FleetReissuanceHealthGate{
		{Name: "signed_trust_distribution", Status: trust},
		{Name: "signed_live_serving", Status: live},
		{Name: "exact_predecessor_revocation", Status: revoked},
	}
}

func incidentVerdictGate(current string, verdict migration.Verdict) string {
	if current == servedstatus.FleetGateFailed || verdict == migration.VerdictFailed {
		return servedstatus.FleetGateFailed
	}
	if current == servedstatus.FleetGateNotEvaluated || verdict == "" {
		return servedstatus.FleetGateNotEvaluated
	}
	return servedstatus.FleetGatePassed
}

// ledByPerson says that the run is the compromise response to an own CA.
func ledByPerson(run migration.Run) bool {
	return run.Incident != nil && run.Incident.RevocationOnCommand
}

// replacedStillValid says that every service moved and a person has not asked for the
// replaced certificates to be revoked yet, so the run has no final evidence.
func replacedStillValid(run migration.Run) bool {
	return run.Status == migration.RunComplete && run.Incident != nil &&
		run.Incident.RevocationOnCommand && !run.Incident.RevocationStarted
}

func applyMigrationRunToIncident(incident *store.IncidentFleetReissuanceRun, run migration.Run) {
	if incident == nil {
		return
	}
	incident.Status = string(run.Status)
	incident.Phase = "planned"
	incident.HaltedReason = run.HaltReason
	incident.NextBatchIndex = len(run.Waves) + 1
	for index, wave := range run.Waves {
		if wave.Started && wave.Phase != migration.PhaseComplete && wave.Phase != migration.PhaseRolledBack {
			incident.Phase = wave.ID + ":" + string(wave.Phase)
			incident.NextBatchIndex = index + 1
			break
		}
		if wave.Started {
			incident.Phase = wave.ID + ":" + string(wave.Phase)
		}
	}
	if run.Status == migration.RunComplete {
		incident.Status = "executed"
		incident.Phase = "fleet_reissued_verified_and_predecessors_revoked"
		if replacedStillValid(run) {
			incident.Status, incident.Phase = "moved", "waiting_to_revoke_replaced_certificates"
		}
	}
	if run.Status == migration.RunRolledBack {
		incident.Status = "rolled_back"
		incident.Phase = "failed_cohort_rolled_back"
	}
	incident.Batches = incidentBatches(run)
	incident.HealthGates = incidentHealthGates(run)
}

func (a *API) sealTerminalIncidentEvidence(ctx context.Context, tenantID string, run migration.Run, incident *store.IncidentFleetReissuanceRun) error {
	// A run that a person leads holds up to a hundred services, and its signed evidence is
	// then larger than one event: the export builds it when it is asked for.
	if (run.Status != migration.RunComplete && run.Status != migration.RunRolledBack) || ledByPerson(run) {
		return nil
	}
	if incident == nil || a.audit == nil {
		return errors.New("terminal incident migration cannot be recorded without the audit signer")
	}
	if incident.EvidenceBundleFormat == "jws" && strings.TrimSpace(incident.EvidenceBundle) != "" {
		return nil
	}
	bundle, err := a.audit.Export(ctx, audit.Query{TenantID: tenantID, Contains: run.ID})
	if err != nil {
		return err
	}
	incident.EvidenceBundleFormat = "jws"
	incident.EvidenceBundle = bundle
	return nil
}

func (a *API) hydrateFleetReissuanceResponse(ctx context.Context, tenantID string, resp *fleetReissuanceRunResponse) {
	for _, id := range resp.ReplacementIdentityIDs {
		if ident, err := a.store.GetIdentity(ctx, tenantID, id); err == nil {
			replacement, err := a.observedIdentity(ctx, tenantID, ident)
			if err != nil {
				// This optional expansion must still show the replacement ID
				// with an unconfirmed result when proof cannot be read.
				replacement = toIdentityResponse(ident)
			}
			resp.ReplacementIdentities = append(resp.ReplacementIdentities, replacement)
		}
	}
	for _, id := range resp.ConnectorDeliveryIDs {
		if delivery, err := a.store.GetConnectorDeliveryReceipt(ctx, tenantID, id); err == nil {
			resp.ConnectorDeliveries = append(resp.ConnectorDeliveries, toConnectorDeliveryResponse(delivery))
		}
	}
	if resp.GraphEnumerationMissingIdentityIDs == nil {
		resp.GraphEnumerationMissingIdentityIDs = []string{}
	}
	// A20/A21: the graph enumeration and revocation publication gates are
	// computed on every read, for both run shapes, from the live store and the
	// revocation-health observations. A gate the run never carried is appended
	// so the verdict is reported rather than implied.
	if a.store != nil {
		asserted := operatorAssertedGates(resp.HealthGates)
		var enumeration fleetEnumerationOutcome
		if !resp.skipEstate {
			enumeration = a.fleetEnumerationOracle(ctx, tenantID, resp.IssuerID, resp.AffectedIdentityIDs)
		}
		resp.GraphEnumerationLiveIdentities = enumeration.Live
		if len(enumeration.Missing) > 0 {
			resp.GraphEnumerationMissingIdentityIDs = enumeration.Missing
		}
		resp.HealthGates = evaluateFleetComputedGate(resp.HealthGates, asserted, fleetGraphEnumerationGateName, fleetGraphEnumerationVerdict(enumeration))
		publication := a.fleetRevocationPublicationOracle(ctx, tenantID, resp.IssuerID, resp.RevokedIdentityIDs, resp.UpdatedAt)
		resp.RevocationPublication = fleetRevocationPublicationResponse{
			Observed: publication.Evaluated, Fresh: publication.Fresh, Expiring: publication.Expiring,
			Stale: publication.Stale, Unreachable: publication.Unreachable, Current: publication.Current,
		}
		resp.HealthGates = evaluateFleetComputedGate(resp.HealthGates, asserted, fleetRevocationPublicationGateName, fleetRevocationPublicationVerdict(publication))
	}
	a.hydrateFleetRunSites(ctx, tenantID, resp)
	// H3 rows are projections of H2's signed gate receipts. The legacy D6 read
	// hydration below derives synthetic batch labels from replacement identities;
	// applying it here would overwrite the authoritative H2 cursor.
	if resp.MigrationRunID != "" {
		return
	}
	// D6: derive the replacement-deployment gate from what the endpoints are
	// actually serving. Computed at READ time rather than frozen at run time,
	// because verification is a loop — an endpoint that was serving correctly
	// when the run finished can stop, and a gate that never re-evaluated would
	// go on showing a pass for a fleet that has since diverged.
	if a.store != nil {
		plannedReplacementIDs := fleetPlannedReplacementIDs(resp.Batches)
		if len(plannedReplacementIDs) > 0 {
			outcome, err := a.store.SummarizeFleetVerification(ctx, tenantID, plannedReplacementIDs)
			if err == nil {
				resp.HealthGates = evaluateFleetDeploymentGate(resp.HealthGates, operatorAssertedGates(resp.HealthGates), outcome)
				resp.VerifiedReplacements = outcome.Verified
				resp.FailedReplacements = outcome.Failed
				resp.UnverifiedReplacements = outcome.Unverified
			}
		}
		// H3: each batch's gate is recomputed from ITS OWN replacements before
		// anything is reported. Done here, on the read, so a gate reflects what
		// verification says NOW rather than what it said when the run was
		// recorded — during an incident the two diverge constantly, and the
		// stale one is the one that gets acted on.
		resp.Batches = evaluateFleetBatchGates(ctx, a.store, tenantID, resp.Batches)

		// This read may explain the durable canary state, but it never rewrites
		// batch labels. Halting is a worker-side event-sourced mutation.
		switch {
		case resp.HaltedReason != "":
			resp.CanaryState = "failed"
			resp.CanaryDetail = resp.HaltedReason
		case evaluateCanary(ctx, a.store, tenantID, resp.Batches) == canaryFailed:
			resp.CanaryState = "failed"
			resp.CanaryDetail = "signed canary verification failed; the worker has not yet persisted the halt"
		case evaluateCanary(ctx, a.store, tenantID, resp.Batches) == canaryHealthy:
			resp.CanaryState = "healthy"
		default:
			// Pending. The rest waits rather than proceeding on silence: "we
			// have not looked" and "it is fine" are the two things this
			// workstream exists to keep apart.
			resp.CanaryState = "pending"
			resp.CanaryDetail = "the canary batch has not been verified yet; the remaining " +
				"batches wait rather than proceeding on an unverified first batch"
		}
	}
}

// hydrateFleetRunSites adds the services of a run that a person leads.
func (a *API) hydrateFleetRunSites(ctx context.Context, tenantID string, resp *fleetReissuanceRunResponse) {
	if a.store == nil || resp.MigrationRunID == "" {
		return
	}
	held, err := a.store.GetMigrationRun(ctx, tenantID, resp.MigrationRunID)
	if err != nil || held.Run.Incident == nil || !held.Run.Incident.RevocationOnCommand {
		return
	}
	sites, err := a.fleetRunSites(ctx, tenantID, held.Run)
	if err != nil {
		return // The run is still readable; the list appears on the next read.
	}
	// The run itself says where it stands. Its mirror in the incident record can lag behind
	// two receipts that arrive together.
	mirror := store.IncidentFleetReissuanceRun{}
	applyMigrationRunToIncident(&mirror, held.Run)
	resp.Status, resp.Phase, resp.HaltedReason = mirror.Status, mirror.Phase, mirror.HaltedReason
	resp.Sites, resp.AwaitingConfirmation = sites, held.Run.AwaitingConfirmation
	resp.RevocationStarted = held.Run.Incident.RevocationStarted
	resp.CanRevokeReplaced = replacedStillValid(held.Run)
	if resp.skipEstate {
		return
	}
	if ca, own, err := a.compromisedAuthority(ctx, tenantID, held.Run.Incident.CompromisedIssuerID); err == nil && own {
		if anchors, err := a.fleetAnchors(ctx, tenantID, ca); err == nil {
			resp.Anchors = anchors
		}
	}
}

func fleetPlannedReplacementIDs(batches []store.FleetReissuanceBatch) []string {
	var ids []string
	for _, batch := range batches {
		ids = append(ids, batch.ReplacementIdentityIDs...)
	}
	return ids
}

// operatorAssertedGates records which gates an operator set explicitly at
// creation time, so a computed verdict never overwrites an attestation.
//
// A gate that is anything other than not_evaluated when the run is read was put
// there by a person. That person may have inspected something this control
// plane cannot see, which makes them the better authority — replacing their
// answer with a derived one would discard the more informed of the two.
func operatorAssertedGates(gates []store.FleetReissuanceHealthGate) map[string]bool {
	out := map[string]bool{}
	for _, g := range gates {
		if strings.TrimSpace(g.Status) != "" && strings.TrimSpace(g.Status) != servedstatus.FleetGateNotEvaluated {
			out[strings.ToLower(strings.TrimSpace(g.Name))] = true
		}
	}
	return out
}

// buildFleetBatches creates the durable execution plan. The request path changes
// only batch one from planned to queued; the fleet worker is the sole publisher
// of every later batch.
// fleetDeploymentGateName is the gate D6 computes from verification receipts.
const fleetDeploymentGateName = "replacement deployment"

// evaluateFleetDeploymentGate replaces the not_evaluated placeholder with a
// verdict derived from what endpoints are actually serving.
//
// Never overwrites a gate an OPERATOR asserted. An operator who has inspected
// something this control plane cannot see is the better authority, and silently
// replacing their attestation with a computed value would discard the more
// informed answer.
func evaluateFleetDeploymentGate(
	gates []store.FleetReissuanceHealthGate,
	operatorAsserted map[string]bool,
	outcome store.FleetVerificationOutcome,
) []store.FleetReissuanceHealthGate {
	for i, gate := range gates {
		if !strings.EqualFold(strings.TrimSpace(gate.Name), fleetDeploymentGateName) {
			continue
		}
		if operatorAsserted[strings.ToLower(strings.TrimSpace(gate.Name))] {
			continue
		}
		gates[i].Status = fleetDeploymentVerdict(outcome)
	}
	return gates
}

// fleetDeploymentVerdict maps verification counts onto the gate vocabulary.
//
// Failure dominates, and absence beats success. Those two rules are the whole
// point: an operator reading a green run during an incident must be able to
// trust that nothing in it is known-broken and that nothing in it is merely
// unlooked-at.
func fleetDeploymentVerdict(o store.FleetVerificationOutcome) string {
	switch {
	case o.Failed > 0:
		return servedstatus.FleetGateFailed
	case o.Unverified > 0 || o.Verified == 0:
		// Even one unverified replacement keeps the gate unevaluated. A run
		// that is 99% verified is not a run that passed — it is a run with an
		// endpoint nobody looked at, and during an incident that is exactly the
		// endpoint worth knowing about.
		return servedstatus.FleetGateNotEvaluated
	default:
		return servedstatus.FleetGatePassed
	}
}

func buildFleetBatches(identityIDs, replacementIDs []string, batchSize int) []store.FleetReissuanceBatch {
	if batchSize <= 0 {
		batchSize = 25
	}
	var batches []store.FleetReissuanceBatch
	for start, index := 0, 1; start < len(identityIDs); start, index = start+batchSize, index+1 {
		end := start + batchSize
		if end > len(identityIDs) {
			end = len(identityIDs)
		}
		// Not evaluated until this batch's OWN replacements have been observed.
		//
		// This used to round-robin the run's gate list across batches —
		// gates[(index-1)%len(gates)] — so batch 1 wore the first gate's label,
		// batch 2 the second, and it wrapped. A batch's health gate therefore
		// said nothing whatever about that batch, which is worse than showing
		// nothing: during an incident it reads as per-batch evidence, and an
		// operator deciding whether to continue a fleet reissue is exactly the
		// reader who would act on it.
		//
		// The per-batch verdict is computed by evaluateFleetBatchGates below,
		// from the batch's own replacement identities. Planned batches start
		// unevaluated because nothing has been looked at yet, which is the true
		// statement.
		gate := servedstatus.FleetGateNotEvaluated
		batches = append(batches, store.FleetReissuanceBatch{
			Index: index, Status: servedstatus.FleetBatchPlanned, IdentityIDs: append([]string(nil), identityIDs[start:end]...),
			ReplacementIdentityIDs: append([]string(nil), replacementIDs[start:end]...), HealthGate: gate,
		})
	}
	return batches
}

// evaluateFleetBatchGates gives each batch a verdict from ITS OWN replacements
// (epic H3).
//
// Per batch rather than per run, because the decision a fleet reissue asks an
// operator to make is per batch: continue, halt, or roll back. A run-wide gate
// answers a question nobody is asking at that moment — it tells you the estate
// is imperfect without telling you whether THIS wave landed.
//
// Batches that have not executed are left alone. A planned batch has nothing to
// verify, and stamping it with a verdict derived from an empty set would make
// "not evaluated" and "evaluated and found nothing" the same string.
func evaluateFleetBatchGates(
	ctx context.Context,
	st *store.Store,
	tenantID string,
	batches []store.FleetReissuanceBatch,
) []store.FleetReissuanceBatch {
	if st == nil {
		return batches
	}
	for i := range batches {
		if batches[i].Status == servedstatus.FleetBatchPlanned ||
			batches[i].Status == servedstatus.FleetBatchQueued ||
			batches[i].Status == servedstatus.FleetBatchHalted {
			continue
		}
		if len(batches[i].ReplacementIdentityIDs) == 0 {
			continue
		}
		outcome, err := st.SummarizeFleetVerification(ctx, tenantID, batches[i].ReplacementIdentityIDs)
		if err != nil {
			// A read failure is not a verdict. Leaving the gate as it stands is
			// the only honest option: reporting passed would be a lie and
			// reporting failed would halt a healthy run over a transient error.
			continue
		}
		batches[i].HealthGate = fleetDeploymentVerdict(outcome)
	}
	return batches
}
