// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

const ownerRemediationCapability = "CAP-REM-02"

type ownerRemediationQueueResponse struct {
	Capability  string                   `json:"capability"`
	Status      string                   `json:"status"`
	GeneratedAt time.Time                `json:"generated_at"`
	Summary     ownerRemediationSummary  `json:"summary"`
	Items       []ownerRemediationAction `json:"items"`
	Evidence    []string                 `json:"evidence_refs"`
}

type ownerRemediationSummary struct {
	Total    int `json:"total"`
	Open     int `json:"open"`
	Accepted int `json:"accepted"`
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
}

type ownerRemediationAction struct {
	ID                  string   `json:"id"`
	OwnerID             string   `json:"owner_id"`
	OwnerName           string   `json:"owner_name"`
	OwnerEmail          string   `json:"owner_email,omitempty"`
	InventoryID         string   `json:"inventory_id"`
	TargetIdentityID    string   `json:"target_identity_id,omitempty"`
	DisplayName         string   `json:"display_name"`
	Kind                string   `json:"kind"`
	Source              string   `json:"source"`
	PlaybookID          string   `json:"playbook_id"`
	Action              string   `json:"action"`
	Status              string   `json:"status"`
	Severity            string   `json:"severity"`
	RiskScore           int      `json:"risk_score"`
	Connector           string   `json:"connector"`
	Target              string   `json:"target"`
	Reason              string   `json:"reason"`
	Recommendation      string   `json:"recommendation"`
	RemoveScopes        []string `json:"remove_scopes"`
	RecommendedScopes   []string `json:"recommended_scopes"`
	EvidenceRefs        []string `json:"evidence_refs"`
	RollbackRef         string   `json:"rollback_ref"`
	RemediationRunID    string   `json:"remediation_run_id,omitempty"`
	ConnectorDeliveryID string   `json:"connector_delivery_id,omitempty"`
}

type ownerRemediationAcceptRequest struct {
	Reason            string   `json:"reason"`
	Connector         string   `json:"connector"`
	Target            string   `json:"target"`
	RemoveScopes      []string `json:"remove_scopes"`
	RecommendedScopes []string `json:"recommended_scopes"`
	RollbackRef       string   `json:"rollback_ref"`
}

type ownerRemediationRunResponse struct {
	Capability     string                         `json:"capability"`
	Status         string                         `json:"status"`
	Action         ownerRemediationAction         `json:"action"`
	RemediationRun remediationPlaybookRunResponse `json:"remediation_run"`
}

func (a *API) listOwnerRemediationActions(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	principal, _ := r.Context().Value(principalCtxKey).(authz.Principal)
	ownerIDFilter := strings.TrimSpace(r.URL.Query().Get("owner_id"))
	if !ownerRemediationAuthorized(principal, tenantID, false) {
		a.writeError(w, errStatus(http.StatusForbidden, "owner remediation actions require incident read permission"))
		return
	}
	actions, err := a.ownerRemediationActions(r.Context(), tenantID)
	if err != nil {
		a.writeError(w, err)
		return
	}
	visible := make([]ownerRemediationAction, 0, len(actions))
	for _, action := range actions {
		if ownerIDFilter != "" && action.OwnerID != ownerIDFilter {
			continue
		}
		visible = append(visible, action)
	}
	a.writeJSON(w, http.StatusOK, ownerRemediationQueueResponse{
		Capability:  ownerRemediationCapability,
		Status:      "served",
		GeneratedAt: time.Now().UTC(),
		Summary:     ownerRemediationSummaryFor(visible),
		Items:       visible,
		Evidence: []string{
			"GET /api/v1/nhi/posture/overprivilege",
			"remediation.playbook_run.recorded",
			orchestrator.DestinationConnectorRightSize + " outbox",
		},
	})
}

//trstctl:mutation
func (a *API) acceptOwnerRemediationAction(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	actionID := r.PathValue("id")
	var req ownerRemediationAcceptRequest
	if err := decodeJSON(r, &req); err != nil {
		a.writeError(w, errWithStatus(http.StatusBadRequest, err))
		return
	}
	binding, err := rightSizeRequestBinding(r, canonicalOwnerRightSizeCommand(req))
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.mutateDurableBound(w, r, idempotencyKey, binding, func(ctx context.Context, tenantID string) (int, any, error) {
		if replay, found, err := a.durableRightSizeReplay(ctx, tenantID, idempotencyKey, binding); err != nil {
			return 0, nil, err
		} else if found {
			return replay.InitialHTTPStatus, json.RawMessage(replay.InitialResponse), nil
		}
		principal, _ := ctx.Value(principalCtxKey).(authz.Principal)
		if !ownerRemediationAuthorized(principal, tenantID, true) {
			return 0, nil, errStatus(http.StatusForbidden, "owner remediation actions require incident write permission")
		}
		action, err := a.ownerRemediationActionByID(ctx, tenantID, actionID)
		if err != nil {
			return 0, nil, err
		}
		target, err := ownerRemediationTarget(action, req.Target)
		if err != nil {
			return 0, nil, err
		}
		connector, err := ownerRemediationConnector(action, req.Connector)
		if err != nil {
			return 0, nil, err
		}
		runReq := remediationPlaybookRunRequest{
			TargetIdentityID:  action.TargetIdentityID,
			InventoryID:       action.InventoryID,
			Reason:            firstNonEmpty(strings.TrimSpace(req.Reason), action.Reason),
			Connector:         connector,
			Target:            target,
			RemoveScopes:      normalizedScopeSelection(req.RemoveScopes, action.RemoveScopes),
			RecommendedScopes: normalizedScopeSelection(req.RecommendedScopes, action.RecommendedScopes),
			RollbackRef:       firstNonEmpty(strings.TrimSpace(req.RollbackRef), action.RollbackRef),
		}
		run, err := a.prepareRightSizePlaybook(ctx, tenantID, principal, runReq, idempotencyKey)
		if err != nil {
			return 0, nil, err
		}
		run.TenantID = tenantID
		run.RequestBinding = binding
		run.InitialHTTPStatus = http.StatusCreated
		run.CreatedAt = time.Now().UTC()
		run.UpdatedAt = run.CreatedAt
		action.Status = "accepted"
		action.RemediationRunID = run.ID
		if run.ConnectorDeliveryID != nil {
			action.ConnectorDeliveryID = *run.ConnectorDeliveryID
		}
		initial, err := json.Marshal(ownerRemediationRunResponse{
			Capability:     ownerRemediationCapability,
			Status:         "accepted",
			Action:         action,
			RemediationRun: a.initialRightSizeRunResponse(ctx, tenantID, run),
		})
		if err != nil {
			return 0, nil, err
		}
		run.InitialResponse = initial
		authoritative, err := a.orch.RecordConnectorRightSizeOperation(ctx, tenantID, run)
		if err != nil {
			return 0, nil, err
		}
		return authoritative.InitialHTTPStatus, json.RawMessage(authoritative.InitialResponse), nil
	})
}

func canonicalOwnerRightSizeCommand(req ownerRemediationAcceptRequest) ownerRemediationAcceptRequest {
	return ownerRemediationAcceptRequest{
		Reason: strings.TrimSpace(req.Reason), Connector: strings.TrimSpace(req.Connector),
		Target: strings.TrimSpace(req.Target), RemoveScopes: canonicalRightSizeScopes(req.RemoveScopes),
		RecommendedScopes: canonicalRightSizeScopes(req.RecommendedScopes),
		RollbackRef:       strings.TrimSpace(req.RollbackRef),
	}
}

func ownerRemediationTarget(action ownerRemediationAction, requested string) (string, error) {
	requested = strings.TrimSpace(requested)
	if action.Target == "" || (requested != "" && requested != action.Target) {
		return "", errStatus(http.StatusBadRequest, "remediation target must match the current finding")
	}
	return action.Target, nil
}

func ownerRemediationConnector(action ownerRemediationAction, requested string) (string, error) {
	requested = strings.TrimSpace(requested)
	if action.Connector == "" || (requested != "" && requested != action.Connector) {
		return "", errStatus(http.StatusBadRequest, "remediation connector must match the current action")
	}
	return action.Connector, nil
}

func (a *API) ownerRemediationActionByID(ctx context.Context, tenantID, id string) (ownerRemediationAction, error) {
	actions, err := a.ownerRemediationActions(ctx, tenantID)
	if err != nil {
		return ownerRemediationAction{}, err
	}
	for _, action := range actions {
		if action.ID != id {
			continue
		}
		return action, nil
	}
	return ownerRemediationAction{}, errStatus(http.StatusNotFound, "owner remediation action not found")
}

func (a *API) ownerRemediationActions(ctx context.Context, tenantID string) ([]ownerRemediationAction, error) {
	posture, err := a.nhiOverPrivilegePosture(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	owners, err := a.store.ListOwners(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	ownerByID := make(map[string]store.Owner, len(owners))
	for _, owner := range owners {
		ownerByID[owner.ID] = owner
	}
	accepted, err := a.acceptedOwnerRemediationRuns(ctx, tenantID, posture.Findings)
	if err != nil {
		return nil, err
	}
	actions := make([]ownerRemediationAction, 0, len(posture.Findings))
	for _, finding := range posture.Findings {
		owner, ok := ownerByID[finding.OwnerID]
		if !ok || owner.ID == "" {
			continue
		}
		action := ownerRemediationActionFromFinding(finding, owner)
		if run, ok := accepted[action.InventoryID]; ok {
			action.Status = "accepted"
			action.RemediationRunID = run.ID
			if run.ConnectorDeliveryID != nil {
				action.ConnectorDeliveryID = *run.ConnectorDeliveryID
			}
		}
		actions = append(actions, action)
	}
	return actions, nil
}

func (a *API) acceptedOwnerRemediationRuns(ctx context.Context, tenantID string, findings []nhiOverPrivilegeFinding) (map[string]store.LatestRemediationRun, error) {
	ids := make([]string, 0, len(findings))
	for _, f := range findings {
		ids = append(ids, f.InventoryID)
	}
	runs, err := a.store.LatestInventoryRemediations(ctx, tenantID, ids, []string{remediationPlaybookRightSizeNHI}, "")
	if err != nil {
		return nil, err
	}
	out := make(map[string]store.LatestRemediationRun, len(runs))
	for _, run := range runs {
		out[run.InventoryID] = run
	}
	return out, nil
}

func ownerRemediationActionFromFinding(finding nhiOverPrivilegeFinding, owner store.Owner) ownerRemediationAction {
	identityID := ""
	if strings.HasPrefix(finding.InventoryID, "identity/") {
		identityID = strings.TrimPrefix(finding.InventoryID, "identity/")
	}
	target := firstNonEmpty(finding.Ref, finding.InventoryID)
	return ownerRemediationAction{
		ID:                ownerRemediationActionID(finding),
		OwnerID:           owner.ID,
		OwnerName:         owner.Name,
		OwnerEmail:        owner.Email,
		InventoryID:       finding.InventoryID,
		TargetIdentityID:  identityID,
		DisplayName:       finding.DisplayName,
		Kind:              finding.Kind,
		Source:            finding.Source,
		PlaybookID:        remediationPlaybookRightSizeNHI,
		Action:            "right_size",
		Status:            "open",
		Severity:          finding.Severity,
		RiskScore:         finding.RiskScore,
		Connector:         "least-privilege",
		Target:            target,
		Reason:            "incident operator accepted least-privilege right-size remediation",
		Recommendation:    finding.Recommendation,
		RemoveScopes:      append([]string(nil), finding.UnusedScopes...),
		RecommendedScopes: append([]string(nil), finding.RecommendedScopes...),
		EvidenceRefs:      append([]string{"nhi_posture:CAP-POST-01"}, finding.EvidenceRefs...),
		RollbackRef:       "restore prior grants " + strings.Join(finding.UnusedScopes, ","),
	}
}

func ownerRemediationActionID(finding nhiOverPrivilegeFinding) string {
	source := firstNonEmpty(finding.InventoryID, finding.Ref, finding.DisplayName)
	return "right-size-" + base64.RawURLEncoding.EncodeToString([]byte(source))
}

func ownerRemediationAuthorized(principal authz.Principal, tenantID string, accept bool) bool {
	scope := authz.Scope{TenantID: tenantID}
	if accept {
		return principal.Can(authz.IncidentsWrite, scope)
	}
	return principal.Can(authz.IncidentsRead, scope)
}

func ownerRemediationSummaryFor(actions []ownerRemediationAction) ownerRemediationSummary {
	var summary ownerRemediationSummary
	for _, action := range actions {
		summary.Total++
		switch action.Status {
		case "accepted":
			summary.Accepted++
		default:
			summary.Open++
		}
		switch action.Severity {
		case "critical":
			summary.Critical++
		case "high":
			summary.High++
		case "medium":
			summary.Medium++
		default:
			summary.Low++
		}
	}
	return summary
}
