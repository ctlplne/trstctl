// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strings"
	"time"
	"unicode"

	guuid "github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/servedstatus"
	"trstctl.com/trstctl/internal/store"
)

const (
	remediationPlaybookRevokeIdentity = "identity-revoke"
	remediationPlaybookRotateIdentity = "credential-rotate"
	remediationPlaybookRightSizeNHI   = "nhi-right-size"
)

type remediationPlaybookCatalogResponse struct {
	Capability  string                `json:"capability"`
	Status      string                `json:"status"`
	GeneratedAt time.Time             `json:"generated_at"`
	Items       []remediationPlaybook `json:"items"`
}

type remediationPlaybook struct {
	ID              string   `json:"id"`
	Name            string   `json:"name"`
	Action          string   `json:"action"`
	Status          string   `json:"status"`
	Capability      string   `json:"capability"`
	Summary         string   `json:"summary"`
	ExternalEffect  string   `json:"external_effect"`
	RequiredInputs  []string `json:"required_inputs"`
	EvidenceSources []string `json:"evidence_sources"`
}

type remediationPlaybookRunRequest struct {
	TargetIdentityID  string   `json:"target_identity_id"`
	InventoryID       string   `json:"inventory_id"`
	Reason            string   `json:"reason"`
	Connector         string   `json:"connector"`
	Target            string   `json:"target"`
	ReplacementName   string   `json:"replacement_name"`
	RemoveScopes      []string `json:"remove_scopes"`
	RecommendedScopes []string `json:"recommended_scopes"`
	RollbackRef       string   `json:"rollback_ref"`
	// RevocationReason is the RFC 5280 reason the revoke and rotate playbooks
	// revoke with; Reason stays the operator's free text on the run.
	RevocationReason string `json:"revocation_reason,omitempty"`
	// VerificationTimeoutSeconds bounds how long a credential rotation waits
	// for its replacement's signed, verified delivery before it keeps the
	// original and records a finding.
	VerificationTimeoutSeconds int `json:"verification_timeout_seconds,omitempty"`
}

// Credential-rotate verification deadline bounds.
const (
	rotateVerificationDefault = time.Hour
	rotateVerificationMin     = 5 * time.Minute
	rotateVerificationMax     = 7 * 24 * time.Hour
)

type remediationPlaybookRunResponse struct {
	ID                  string                     `json:"id"`
	TenantID            string                     `json:"tenant_id"`
	PlaybookID          string                     `json:"playbook_id"`
	TargetIdentityID    string                     `json:"target_identity_id"`
	InventoryID         string                     `json:"inventory_id"`
	Status              string                     `json:"status"`
	Phase               string                     `json:"phase"`
	Action              string                     `json:"action"`
	Reason              string                     `json:"reason"`
	Connector           string                     `json:"connector"`
	Target              string                     `json:"target"`
	OutboxID            *int64                     `json:"outbox_id,omitempty"`
	ConnectorDeliveryID *string                    `json:"connector_delivery_id,omitempty"`
	ScopeDelta          json.RawMessage            `json:"scope_delta"`
	EvidenceRefs        []string                   `json:"evidence_refs"`
	RollbackRefs        []string                   `json:"rollback_refs"`
	IdempotencyKey      string                     `json:"idempotency_key"`
	CreatedBy           string                     `json:"created_by"`
	CreatedAt           time.Time                  `json:"created_at"`
	UpdatedAt           time.Time                  `json:"updated_at"`
	ConnectorDelivery   *connectorDeliveryResponse `json:"connector_delivery,omitempty"`
}

func remediationPlaybookCatalog() remediationPlaybookCatalogResponse {
	return remediationPlaybookCatalogResponse{
		Capability:  "CAP-REM-01",
		Status:      "served",
		GeneratedAt: time.Now().UTC(),
		Items: []remediationPlaybook{
			{
				ID: remediationPlaybookRevokeIdentity, Name: "Revoke identity",
				Action: "revoke", Status: "served", Capability: "CAP-REM-01",
				Summary:        "Revokes an issued, deployed, or renewing identity through the lifecycle state machine.",
				ExternalEffect: "revocation.publish outbox",
				RequiredInputs: []string{"target_identity_id"},
				EvidenceSources: []string{
					"identity lifecycle transition",
					"remediation.playbook_run.recorded event",
				},
			},
			{
				ID: remediationPlaybookRotateIdentity, Name: "Rotate credential",
				Action: "rotate", Status: "served", Capability: "CAP-REM-01",
				Summary: "Issues a replacement for the identity's deployment target and revokes the original only after " +
					"the replacement's delivery is signed and verified; if that does not happen in time, the original " +
					"stays valid and a finding is raised.",
				ExternalEffect: "ca.issue, connector.deploy, " + orchestrator.DestinationRotateVerification + ", revocation.publish outbox",
				RequiredInputs: []string{"target_identity_id"},
				EvidenceSources: []string{
					"replacement identity lifecycle transitions",
					"signed delivery verification receipt",
					"remediation.playbook_run.recorded event",
				},
			},
			{
				ID: remediationPlaybookRightSizeNHI, Name: "Right-size NHI grants",
				Action: "right_size", Status: "served", Capability: "CAP-REM-01",
				Summary:        "Queues a least-privilege connector intent from usage-backed NHI over-privilege evidence.",
				ExternalEffect: orchestrator.DestinationConnectorRightSize + " outbox",
				RequiredInputs: []string{"inventory_id or target_identity_id"},
				EvidenceSources: []string{
					"GET /api/v1/nhi/posture/overprivilege",
					"connector delivery receipt",
					"remediation.playbook_run.recorded event",
				},
			},
		},
	}
}

func (a *API) listRemediationPlaybooks(w http.ResponseWriter, r *http.Request) {
	a.writeJSON(w, http.StatusOK, remediationPlaybookCatalog())
}

//trstctl:mutation
func (a *API) runRemediationPlaybook(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	playbookID := r.PathValue("id")
	if playbookID == remediationPlaybookRightSizeNHI {
		a.runConnectorRightSizePlaybook(w, r, idempotencyKey)
		return
	}
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		var req remediationPlaybookRunRequest
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		principal, _ := ctx.Value(principalCtxKey).(authz.Principal)
		switch playbookID {
		case remediationPlaybookRevokeIdentity:
			run, err := a.runRevokePlaybook(ctx, tenantID, principal, req, idempotencyKey)
			if err != nil {
				return 0, nil, err
			}
			return http.StatusCreated, a.remediationPlaybookRunResponse(ctx, tenantID, run), nil
		case remediationPlaybookRotateIdentity:
			if !principal.Can(authz.CertsIssue, authz.Scope{TenantID: tenantID}) {
				return 0, nil, errStatus(http.StatusForbidden, "forbidden: rotate playbook requires "+string(authz.CertsIssue))
			}
			run, err := a.runRotatePlaybook(ctx, tenantID, principal, req, idempotencyKey)
			if err != nil {
				return 0, nil, err
			}
			return http.StatusCreated, a.remediationPlaybookRunResponse(ctx, tenantID, run), nil
		default:
			return 0, nil, errStatus(http.StatusNotFound, "unknown remediation playbook")
		}
	})
}

// runConnectorRightSizePlaybook uses the playbook-run projection as the durable
// idempotency authority. The generic recorder remains only a short-lived response
// cache: after its GC, this path still returns the exact bytes retained on the
// tenant-scoped operation and never reconstructs or re-executes the command.
func (a *API) runConnectorRightSizePlaybook(w http.ResponseWriter, r *http.Request, idempotencyKey string) {
	var req remediationPlaybookRunRequest
	if err := decodeJSON(r, &req); err != nil {
		a.writeError(w, errWithStatus(http.StatusBadRequest, err))
		return
	}
	binding, err := rightSizeRequestBinding(r, canonicalRightSizePlaybookCommand(req))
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
		run, err := a.prepareRightSizePlaybook(ctx, tenantID, principal, req, idempotencyKey)
		if err != nil {
			return 0, nil, err
		}
		run.TenantID = tenantID
		run.RequestBinding = binding
		run.InitialHTTPStatus = http.StatusCreated
		run.CreatedAt = time.Now().UTC()
		run.UpdatedAt = run.CreatedAt
		initial, err := json.Marshal(a.initialRightSizeRunResponse(ctx, tenantID, run))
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

func (a *API) initialRightSizeRunResponse(ctx context.Context, tenantID string, run store.RemediationPlaybookRun) remediationPlaybookRunResponse {
	response := a.remediationPlaybookRunResponse(ctx, tenantID, run)
	if run.ConnectorDeliveryID == nil {
		return response
	}
	var identityID *string
	if run.TargetIdentityID != "" {
		value := run.TargetIdentityID
		identityID = &value
	}
	rollbackRef := ""
	if len(run.RollbackRefs) > 0 {
		rollbackRef = run.RollbackRefs[0]
	}
	identity := orchestrator.ConnectorRightSizeIdentityFor(tenantID, run.IdempotencyKey)
	delivery := toConnectorDeliveryResponse(store.ConnectorDeliveryReceipt{
		ID: *run.ConnectorDeliveryID, TenantID: tenantID, IdentityID: identityID,
		Destination: orchestrator.DestinationConnectorRightSize,
		Connector:   run.Connector, Target: run.Target, Status: servedstatus.ConnectorQueued, Attempts: 0,
		Reason: "least_privilege_right_size_queued", Detail: "usage-backed right-size connector intent queued",
		RollbackRef: rollbackRef, IdempotencyKey: identity.OutboxIdempotencyKey,
		CreatedAt: run.CreatedAt, UpdatedAt: run.UpdatedAt,
	})
	response.ConnectorDelivery = &delivery
	return response
}

func (a *API) durableRightSizeReplay(ctx context.Context, tenantID, idempotencyKey, binding string) (store.RemediationPlaybookRun, bool, error) {
	run, err := a.store.GetRemediationPlaybookRunByIdempotencyKey(ctx, tenantID, idempotencyKey)
	if errors.Is(err, pgx.ErrNoRows) {
		return store.RemediationPlaybookRun{}, false, nil
	}
	if err != nil {
		return store.RemediationPlaybookRun{}, false, err
	}
	if !crypto.ConstantTimeEqual([]byte(run.RequestBinding), []byte(binding)) {
		return store.RemediationPlaybookRun{}, false, orchestrator.ErrIdempotencyConflict
	}
	if run.InitialHTTPStatus == 0 || len(run.InitialResponse) == 0 || !json.Valid(run.InitialResponse) {
		return store.RemediationPlaybookRun{}, false, errors.New("durable right-size operation has no valid initial response")
	}
	return run, true, nil
}

func rightSizeRequestBinding(r *http.Request, command any) (string, error) {
	principal, err := requestPrincipalSubject(r.Context())
	if err != nil {
		return "", err
	}
	escapedPath := ""
	if r.URL != nil {
		escapedPath = r.URL.EscapedPath()
	}
	material, err := json.Marshal(struct {
		Domain      string `json:"domain"`
		Principal   string `json:"principal"`
		Method      string `json:"method"`
		EscapedPath string `json:"escaped_path"`
		Command     any    `json:"command"`
	}{
		Domain: "trstctl.connector-right-size-command.v1", Principal: principal,
		Method: r.Method, EscapedPath: escapedPath, Command: command,
	})
	if err != nil {
		return "", err
	}
	defer secret.Wipe(material)
	return crypto.SHA256Hex(material), nil
}

func canonicalRightSizePlaybookCommand(req remediationPlaybookRunRequest) remediationPlaybookRunRequest {
	return remediationPlaybookRunRequest{
		TargetIdentityID: strings.TrimSpace(req.TargetIdentityID),
		InventoryID:      strings.TrimSpace(req.InventoryID), Reason: strings.TrimSpace(req.Reason),
		Connector: strings.TrimSpace(req.Connector), Target: strings.TrimSpace(req.Target),
		ReplacementName:   strings.TrimSpace(req.ReplacementName),
		RemoveScopes:      canonicalRightSizeScopes(req.RemoveScopes),
		RecommendedScopes: canonicalRightSizeScopes(req.RecommendedScopes),
		RollbackRef:       strings.TrimSpace(req.RollbackRef),
	}
}

func canonicalRightSizeScopes(values []string) []string {
	set := make(map[string]struct{}, len(values))
	for _, value := range values {
		if normalized := normalizeNHIPostureString(value); normalized != "" {
			set[normalized] = struct{}{}
		}
	}
	out := make([]string, 0, len(set))
	for value := range set {
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}

func (a *API) listRemediationPlaybookRuns(w http.ResponseWriter, r *http.Request) {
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
	playbookID := strings.TrimSpace(r.URL.Query().Get("playbook_id"))
	rows, err := a.store.ListRemediationPlaybookRunsPage(r.Context(), tenantID, playbookID, after, limit)
	if err != nil {
		a.writeError(w, err)
		return
	}
	items := make([]remediationPlaybookRunResponse, 0, len(rows))
	for _, row := range rows {
		items = append(items, a.remediationPlaybookRunResponse(r.Context(), tenantID, row))
	}
	next := ""
	if len(rows) == limit {
		next = encodeCursor(rows[len(rows)-1].ID)
	}
	a.writeJSON(w, http.StatusOK, listResponse{Items: items, NextCursor: next})
}

func (a *API) getRemediationPlaybookRun(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	row, err := a.store.GetRemediationPlaybookRun(r.Context(), tenantID, r.PathValue("id"))
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, a.remediationPlaybookRunResponse(r.Context(), tenantID, row))
}

func (a *API) runRevokePlaybook(ctx context.Context, tenantID string, principal authz.Principal, req remediationPlaybookRunRequest, idempotencyKey string) (store.RemediationPlaybookRun, error) {
	identityID := strings.TrimSpace(req.TargetIdentityID)
	if identityID == "" {
		return store.RemediationPlaybookRun{}, errStatus(http.StatusBadRequest, "target_identity_id is required")
	}
	identity, err := a.store.GetIdentity(ctx, tenantID, identityID)
	if err != nil {
		return store.RemediationPlaybookRun{}, err
	}
	if !incidentRevocable(orchestrator.State(identity.Status)) {
		return store.RemediationPlaybookRun{}, errStatus(http.StatusConflict, "revoke playbook requires an issued, deployed, or renewing identity")
	}
	revocationReason, err := playbookRevocationReason(req.RevocationReason, crypto.RevocationReasonUnspecified)
	if err != nil {
		return store.RemediationPlaybookRun{}, err
	}
	if err := a.gateOperatorTransition(ctx, principal, tenantID, identityID, orchestrator.StateRevoked); err != nil {
		return store.RemediationPlaybookRun{}, err
	}
	reason := remediationReason(req.Reason, "revoke playbook")
	if err := a.orch.Transition(ctx, tenantID, identityID, orchestrator.StateRevoked, revocationReason); err != nil {
		return store.RemediationPlaybookRun{}, err
	}
	return a.orch.RecordRemediationPlaybookRun(ctx, tenantID, store.RemediationPlaybookRun{
		ID: guuid.NewString(), PlaybookID: remediationPlaybookRevokeIdentity, TargetIdentityID: identityID,
		InventoryID: "identity/" + identityID, Status: "executed", Phase: "identity_revoked",
		Action: "revoke", Reason: reason, ScopeDelta: json.RawMessage(`{}`),
		EvidenceRefs: []string{"identity:" + identityID, "state:" + string(orchestrator.StateRevoked),
			"revocation_reason:" + revocationReason},
		RollbackRefs:   remediationRollbackRefs(req.RollbackRef, "restore prior credential binding after revocation rollback approval"),
		IdempotencyKey: idempotencyKey, CreatedBy: principal.Subject,
	}, "")
}

// playbookRevocationReason is the RFC 5280 reason a playbook revokes with.
// The revocation publisher accepts nothing else, so free text here would
// leave the identity revoked while its certificates never reach CRL or OCSP.
// keyCompromise is refused: that revocation first contains the key on its
// hosts, which only the identity's own transition carries.
func playbookRevocationReason(requested string, fallback crypto.RevocationReason) (string, error) {
	reason := strings.TrimSpace(requested)
	switch {
	case reason == "":
		return string(fallback), nil
	case !crypto.IsValidRevocationReason(reason) || reason == string(crypto.RevocationReasonRemoveFromCRL):
		return "", errStatus(http.StatusBadRequest, "invalid revocation_reason: use an RFC 5280 reason such as unspecified, superseded, cessationOfOperation or privilegeWithdrawn")
	case reason == string(crypto.RevocationReasonKeyCompromise):
		return "", errStatus(http.StatusUnprocessableEntity, "a keyCompromise revocation contains the key on its hosts first: apply it through POST /api/v1/identities/{id}/transitions with the compromise details")
	}
	return reason, nil
}

// runRotatePlaybook issues a replacement and returns a running run (owner
// decision, batch 14). It neither marks the replacement deployed nor revokes
// the original: the run's verification command does both once the
// replacement's delivery is signed and verified, and keeps the original valid
// with a finding when that does not happen in time.
func (a *API) runRotatePlaybook(ctx context.Context, tenantID string, principal authz.Principal, req remediationPlaybookRunRequest, idempotencyKey string) (store.RemediationPlaybookRun, error) {
	identityID := strings.TrimSpace(req.TargetIdentityID)
	if identityID == "" {
		return store.RemediationPlaybookRun{}, errStatus(http.StatusBadRequest, "target_identity_id is required")
	}
	compromised, err := a.store.GetIdentity(ctx, tenantID, identityID)
	if err != nil {
		return store.RemediationPlaybookRun{}, err
	}
	if !incidentRevocable(orchestrator.State(compromised.Status)) {
		return store.RemediationPlaybookRun{}, errStatus(http.StatusConflict, "rotate playbook requires an issued, deployed, or renewing identity")
	}
	revocationReason, err := playbookRevocationReason(req.RevocationReason, crypto.RevocationReasonSuperseded)
	if err != nil {
		return store.RemediationPlaybookRun{}, err
	}
	timeout, err := rotateVerificationTimeout(req.VerificationTimeoutSeconds)
	if err != nil {
		return store.RemediationPlaybookRun{}, err
	}
	// Both privileged steps are decided before anything changes. The
	// replacement inherits the compromised identity's kind, owner, issuer,
	// attributes and profile, so its issuance is decided on that identity, and
	// a refusal leaves no replacement behind.
	for _, to := range []orchestrator.State{orchestrator.StateRevoked, orchestrator.StateIssued} {
		if err := a.gateOperatorTransition(ctx, principal, tenantID, compromised.ID, to); err != nil {
			return store.RemediationPlaybookRun{}, err
		}
	}
	// The original is revoked only after the replacement's delivery is signed
	// and verified, which this build proves for an X.509 certificate on its
	// deployment target. Anything else could never complete.
	connectorName, target := rotateDeploymentBinding(compromised.Attributes)
	if (compromised.Kind != store.KindX509Certificate && compromised.Kind != "x509") || connectorName == "" {
		return store.RemediationPlaybookRun{}, errStatus(http.StatusConflict,
			"rotate playbook revokes the original only after the replacement's delivery is signed and verified, which needs an "+
				"X.509 identity bound to a deployment target; bind this identity to a target, or revoke it with the identity-revoke playbook")
	}
	reason := remediationReason(req.Reason, "rotate playbook")
	// A replacement keeps the original's DNS name: its certificate is issued
	// for that name and verified on the same endpoint.
	replacementName := compromised.Name
	if requested := strings.TrimSpace(req.ReplacementName); requested != "" && requested != compromised.Name {
		return store.RemediationPlaybookRun{}, errStatus(http.StatusBadRequest,
			"replacement_name must be the original's name: the replacement certificate is issued for that DNS name and verified on the same endpoint")
	}
	runID := guuid.NewString()
	replacement, err := a.orch.CreateIdentity(ctx, tenantID, store.Identity{
		Kind: compromised.Kind, Name: replacementName, OwnerID: compromised.OwnerID,
		IssuerID: compromised.IssuerID, Attributes: rotateReplacementAttributes(compromised.ID, runID, compromised.Attributes),
	})
	if err != nil {
		return store.RemediationPlaybookRun{}, err
	}
	verifyBy := time.Now().UTC().Add(timeout).Truncate(time.Second)
	scopeDelta, err := json.Marshal(map[string]any{
		"replaced_identity_id":    compromised.ID,
		"replacement_identity_id": replacement.ID,
		"revocation_reason":       revocationReason,
		"verify_by":               verifyBy,
	})
	if err != nil {
		return store.RemediationPlaybookRun{}, err
	}
	run := store.RemediationPlaybookRun{
		ID: runID, PlaybookID: remediationPlaybookRotateIdentity, TargetIdentityID: compromised.ID,
		InventoryID: "identity/" + compromised.ID, Status: orchestrator.RotateRunRunning,
		Phase: orchestrator.RotatePhaseAwaitingVerification, Action: "rotate", Reason: reason,
		Connector: connectorName, Target: target, ScopeDelta: scopeDelta,
		EvidenceRefs: []string{"identity:" + compromised.ID, "replacement:" + replacement.ID,
			"revocation_reason:" + revocationReason, "verify_by:" + verifyBy.Format(time.RFC3339)},
		RollbackRefs:   incidentRollbackRefs(compromised.ID, replacement.ID, req.RollbackRef),
		IdempotencyKey: idempotencyKey, CreatedBy: principal.Subject,
	}
	// The run exists before its replacement can be issued, so issuance and a
	// host result already see that the run owns the deployed edge.
	recorded, err := a.orch.RecordRotatePlaybookRun(ctx, tenantID, run)
	if err != nil {
		return store.RemediationPlaybookRun{}, err
	}
	if err := a.orch.Transition(ctx, tenantID, replacement.ID, orchestrator.StateIssued, "remediation playbook replacement issued: "+reason); err != nil {
		run.Status, run.Phase = orchestrator.RotateRunFailed, orchestrator.RotatePhaseIssuanceRefused
		run.TerminalReason = "the replacement's issuance was refused; the original stays valid"
		if _, recordErr := a.orch.RecordRotatePlaybookRun(ctx, tenantID, run); recordErr != nil {
			return store.RemediationPlaybookRun{}, errors.Join(err, recordErr)
		}
		return store.RemediationPlaybookRun{}, err
	}
	return recorded, nil
}

func rotateVerificationTimeout(seconds int) (time.Duration, error) {
	if seconds == 0 {
		return rotateVerificationDefault, nil
	}
	timeout := time.Duration(seconds) * time.Second
	if seconds < 0 || timeout < rotateVerificationMin || timeout > rotateVerificationMax {
		return 0, errStatus(http.StatusBadRequest, "verification_timeout_seconds must be between 300 and 604800")
	}
	return timeout, nil
}

// rotateDeploymentBinding names the connector and target the replacement
// inherits, read the way issuance routes a deployment.
func rotateDeploymentBinding(attributes json.RawMessage) (string, string) {
	var attrs map[string]any
	if len(attributes) == 0 || json.Unmarshal(attributes, &attrs) != nil {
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
		first("deployment_route", "target", "deployment_target", "deployment_target_id", "deployment_location")
}

func rotateReplacementAttributes(replaces, runID string, existing json.RawMessage) json.RawMessage {
	attrs := map[string]any{}
	_ = json.Unmarshal(incidentReplacementAttributes(replaces, existing), &attrs)
	attrs[orchestrator.RotateReplacementRunAttribute] = runID
	body, _ := json.Marshal(attrs)
	return body
}

func (a *API) prepareRightSizePlaybook(ctx context.Context, tenantID string, principal authz.Principal, req remediationPlaybookRunRequest, idempotencyKey string) (store.RemediationPlaybookRun, error) {
	finding, err := a.rightSizeFinding(ctx, tenantID, req)
	if err != nil {
		return store.RemediationPlaybookRun{}, err
	}
	if len(req.RemoveScopes) > 0 && !scopeSelectionAllowed(req.RemoveScopes, finding.UnusedScopes) {
		return store.RemediationPlaybookRun{}, errStatus(http.StatusBadRequest, "remove_scopes must be a subset of the usage-backed unused scopes")
	}
	if len(req.RecommendedScopes) > 0 && !scopeSelectionAllowed(req.RecommendedScopes, finding.RecommendedScopes) {
		return store.RemediationPlaybookRun{}, errStatus(http.StatusBadRequest, "recommended_scopes must be a subset of the usage-backed recommended scopes")
	}
	remove := normalizedScopeSelection(req.RemoveScopes, finding.UnusedScopes)
	recommended := normalizedScopeSelection(req.RecommendedScopes, finding.RecommendedScopes)
	reason := remediationReason(req.Reason, "right-size NHI grants")
	connector, err := rightSizeConnector(principal, tenantID, req.Connector)
	if err != nil {
		return store.RemediationPlaybookRun{}, err
	}
	target, err := rightSizeFindingTarget(finding, req.Target)
	if err != nil {
		return store.RemediationPlaybookRun{}, err
	}
	identityID := ""
	if strings.HasPrefix(finding.InventoryID, "identity/") {
		identityID = strings.TrimPrefix(finding.InventoryID, "identity/")
	}
	scopeDelta, err := json.Marshal(map[string]any{
		"inventory_id":       finding.InventoryID,
		"ref":                finding.Ref,
		"kind":               finding.Kind,
		"source":             finding.Source,
		"granted_scopes":     finding.GrantedScopes,
		"used_scopes":        finding.UsedScopes,
		"remove_scopes":      remove,
		"recommended_scopes": recommended,
		"unused_ratio":       finding.UnusedRatio,
		"risk_score":         finding.RiskScore,
		"posture_capability": "CAP-POST-01",
		"remediation_action": "right_size",
	})
	if err != nil {
		return store.RemediationPlaybookRun{}, err
	}
	operationIdentity := orchestrator.ConnectorRightSizeIdentityFor(tenantID, idempotencyKey)
	deliveryID := operationIdentity.DeliveryID
	return store.RemediationPlaybookRun{
		ID: operationIdentity.OperationID, PlaybookID: remediationPlaybookRightSizeNHI, TargetIdentityID: identityID,
		InventoryID: finding.InventoryID, Status: "queued", Phase: "right_size_connector_intent_queued",
		Action: "right_size", Reason: reason, Connector: connector, Target: target,
		ConnectorDeliveryID: &deliveryID, ScopeDelta: scopeDelta,
		EvidenceRefs:   append([]string{"nhi_posture:CAP-POST-01", "connector_delivery:" + deliveryID}, finding.EvidenceRefs...),
		RollbackRefs:   remediationRollbackRefs(req.RollbackRef, "restore prior grants "+strings.Join(remove, ",")),
		IdempotencyKey: idempotencyKey, CreatedBy: principal.Subject,
	}, nil
}

func rightSizeConnector(principal authz.Principal, tenantID, requested string) (string, error) {
	connector := strings.TrimSpace(requested)
	if connector == "" {
		connector = "least-privilege"
	}
	if connector != "least-privilege" && !principal.Can(authz.ConnectorsWrite, authz.Scope{TenantID: tenantID}) {
		return "", errStatus(http.StatusForbidden, "a non-default right-size connector requires connector write permission")
	}
	return connector, nil
}

func rightSizeFindingTarget(finding nhiOverPrivilegeFinding, requested string) (string, error) {
	target := firstNonEmpty(strings.TrimSpace(finding.Ref), strings.TrimSpace(finding.InventoryID))
	requested = strings.TrimSpace(requested)
	if target == "" || (requested != "" && requested != target) {
		return "", errStatus(http.StatusBadRequest, "right-size target must match the current finding")
	}
	if !rightSizeTargetSafe(target) {
		return "", errStatus(http.StatusBadRequest, "right-size target must be a plain identifier: no dot segments, backslashes, percent escapes or control characters")
	}
	return target, nil
}

// rightSizeTargetSafe (N0105) keeps a right-size target from reshaping the
// path of the bearer-authenticated request sent to the entitlement endpoint:
// no '.' or '..' segment, backslash, percent escape, control character, or
// more than 512 bytes.
func rightSizeTargetSafe(target string) bool {
	if target == "" || len(target) > 512 || strings.ContainsAny(target, `\%?#`) {
		return false
	}
	for _, r := range target {
		if unicode.IsControl(r) {
			return false
		}
	}
	for _, segment := range strings.Split(target, "/") {
		if segment == "." || segment == ".." {
			return false
		}
	}
	return true
}

func (a *API) rightSizeFinding(ctx context.Context, tenantID string, req remediationPlaybookRunRequest) (nhiOverPrivilegeFinding, error) {
	inventoryID := strings.TrimSpace(req.InventoryID)
	identityID := strings.TrimSpace(req.TargetIdentityID)
	if inventoryID == "" && identityID != "" {
		inventoryID = "identity/" + identityID
	}
	if inventoryID == "" {
		return nhiOverPrivilegeFinding{}, errStatus(http.StatusBadRequest, "inventory_id or target_identity_id is required")
	}
	posture, err := a.nhiOverPrivilegePosture(ctx, tenantID)
	if err != nil {
		return nhiOverPrivilegeFinding{}, err
	}
	return selectRightSizeFinding(posture.Findings, inventoryID, identityID)
}

func selectRightSizeFinding(findings []nhiOverPrivilegeFinding, inventoryID, identityID string) (nhiOverPrivilegeFinding, error) {
	for _, finding := range findings {
		if finding.InventoryID != inventoryID {
			continue
		}
		if identityID != "" && finding.InventoryID != "identity/"+identityID && finding.Ref != identityID {
			return nhiOverPrivilegeFinding{}, errStatus(http.StatusBadRequest, "target_identity_id must identify the selected inventory record")
		}
		return finding, nil
	}
	return nhiOverPrivilegeFinding{}, errStatus(http.StatusConflict, "right-size playbook requires usage-backed over-privilege posture evidence")
}

func (a *API) remediationPlaybookRunResponse(ctx context.Context, tenantID string, r store.RemediationPlaybookRun) remediationPlaybookRunResponse {
	delta := r.ScopeDelta
	if len(delta) == 0 {
		delta = json.RawMessage("{}")
	}
	if r.EvidenceRefs == nil {
		r.EvidenceRefs = []string{}
	}
	if r.RollbackRefs == nil {
		r.RollbackRefs = []string{}
	}
	resp := remediationPlaybookRunResponse{
		ID: r.ID, TenantID: r.TenantID, PlaybookID: r.PlaybookID,
		TargetIdentityID: r.TargetIdentityID, InventoryID: r.InventoryID,
		Status: r.Status, Phase: r.Phase, Action: r.Action, Reason: r.Reason,
		Connector: r.Connector, Target: r.Target, OutboxID: maskOutboxIDPtr(r.TenantID, r.OutboxID),
		ConnectorDeliveryID: r.ConnectorDeliveryID, ScopeDelta: delta,
		EvidenceRefs: r.EvidenceRefs, RollbackRefs: r.RollbackRefs,
		IdempotencyKey: r.IdempotencyKey, CreatedBy: r.CreatedBy,
		CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt,
	}
	if r.ConnectorDeliveryID != nil {
		if delivery, err := a.store.GetConnectorDeliveryReceipt(ctx, tenantID, *r.ConnectorDeliveryID); err == nil {
			dr := toConnectorDeliveryResponse(delivery)
			resp.ConnectorDelivery = &dr
		}
	}
	return resp
}

func remediationReason(value, fallback string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return fallback
	}
	return value
}

func remediationRollbackRefs(value, fallback string) []string {
	value = strings.TrimSpace(value)
	if value == "" {
		value = fallback
	}
	return []string{value}
}

func normalizedScopeSelection(selected, fallback []string) []string {
	source := selected
	if len(source) == 0 {
		source = fallback
	}
	out := make([]string, 0, len(source))
	seen := map[string]bool{}
	for _, item := range source {
		trimmed := strings.TrimSpace(item)
		key := normalizeNHIPostureString(trimmed)
		if key == "" || seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, trimmed)
	}
	return out
}

func scopeSelectionAllowed(selected, allowed []string) bool {
	allowedSet := map[string]bool{}
	for _, item := range allowed {
		key := normalizeNHIPostureString(item)
		if key != "" {
			allowedSet[key] = true
		}
	}
	for _, item := range selected {
		key := normalizeNHIPostureString(item)
		if key == "" {
			continue
		}
		if !allowedSet[key] {
			return false
		}
	}
	return true
}
