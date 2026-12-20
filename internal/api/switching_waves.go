// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/custody"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/switchkit"
)

// Renewal waves of a switching import (A265). A wave moves the renewal of a
// bounded set of imported certificates from the other product to trstctl:
// each row gets the one identity trstctl keeps for it, bound to the
// deployment target the wave assigns it (a target carries one active
// identity) and issued through the same transition, approval and profile
// policy as any issuance; the deploy and later renewals follow the identity's
// ordinary lifecycle. The preview names every selected row it
// leaves out and why, and the certificates the other product must stop
// renewing. Rolling a wave back — refused while an issuance or renewal of it
// is in flight — withdraws its queued deploys, pauses each identity's renewal
// on its target and returns the rows to watch-only.

// maxSwitchingWaveRows bounds one wave: waves exist to move renewals over a
// few at a time, each with its own rollback.
const maxSwitchingWaveRows = 100

func (a *API) switchingWaveRoutes() []route {
	idPath := []param{pathUUID("id")}
	return []route{
		{method: "POST", path: "/api/v1/switching/imports/{id}/waves/preview", opID: "previewSwitchingWave", summary: "Plan a renewal wave without changing state: the imported rows it moves to trstctl, each with the deployment target it is assigned and the identity it gets, every assigned row it leaves out and why, and the certificates the other product must stop renewing", handler: a.previewSwitchingWave, pathParams: idPath, reqSchema: "SwitchingWaveRequest", resSchema: "SwitchingWavePreview", successCode: "200", readOnly: true, perm: authz.ConnectorsWrite, alsoRequires: switchingAccountOrderPermissions()},
		{method: "POST", path: "/api/v1/switching/imports/{id}/waves", opID: "cutOverSwitchingWave", summary: "Cut over a previewed renewal wave: each row's identity is bound to its deployment target and issued through the ordinary issuance policy, and trstctl renews it from then on; a changed plan refuses the stale digest", handler: a.cutOverSwitchingWave, pathParams: idPath, reqSchema: "SwitchingWaveRequest", resSchema: "SwitchingWave", successCode: "201", mutation: true, perm: authz.ConnectorsWrite, alsoRequires: append(requiredTenantPermissions(authz.CertsIssue), switchingAccountOrderPermissions()...)},
		{method: "GET", path: "/api/v1/switching/imports/{id}/waves", opID: "listSwitchingWaves", summary: "List an import's renewal waves, newest first", handler: a.listSwitchingWaves, pathParams: idPath, resSchema: "SwitchingWaveList", successCode: "200", perm: authz.CertsRead},
		{method: "GET", path: "/api/v1/switching/waves/{id}", opID: "getSwitchingWave", summary: "Get a renewal wave: each row's identity and its state, the certificates trstctl issued for it and what its endpoint serves", handler: a.getSwitchingWave, pathParams: idPath, resSchema: "SwitchingWave", successCode: "200", perm: authz.CertsRead},
		{method: "POST", path: "/api/v1/switching/waves/{id}/resume", opID: "resumeSwitchingWave", summary: "Continue the original operator's reviewed handoff using the assignments saved with its receipt. Recheck the signing authority, policy, approvals and destinations before issuance.", handler: a.resumeSwitchingWave, pathParams: idPath, reqSchema: "SwitchingWaveResumeRequest", resSchema: "SwitchingWave", successCode: "200", mutation: true, perm: authz.ConnectorsWrite, alsoRequires: append(requiredTenantPermissions(authz.CertsIssue), switchingAccountOrderPermissions()...)},
		{method: "POST", path: "/api/v1/switching/waves/{id}/rollback", opID: "rollbackSwitchingWave", summary: "Roll a renewal wave back once no issuance or renewal of it is in flight: withdraw its queued deploys, pause each identity's renewal on its target and return the rows to watch-only, with a receipt of what trstctl issued", handler: a.rollbackSwitchingWave, pathParams: idPath, reqSchema: "SwitchingWaveRollbackRequest", resSchema: "SwitchingWave", successCode: "200", mutation: true, perm: authz.ConnectorsWrite},
	}
}

type switchingWaveRequest struct {
	Name          string                          `json:"name"`
	Assignments   []store.SwitchingWaveAssignment `json:"assignments"`
	IssuerID      string                          `json:"issuer_id,omitempty"`
	Issuer        *endpointIssuerRequest          `json:"issuer,omitempty"`
	PreviewDigest string                          `json:"preview_digest,omitempty"`
}

type switchingWaveRowPlan struct {
	SourceRoute             *switchkit.SourceRoute                  `json:"source_route,omitempty"`
	CutoverApprovalRequired *bool                                   `json:"cutover_approval_required,omitempty"`
	DNSNames                []string                                `json:"dns_names"`
	KeyOrigin               custody.KeyOrigin                       `json:"key_origin"`
	ProposedProfile         string                                  `json:"proposed_profile,omitempty"`
	Issuance                *store.OperationApprovalIssuanceBinding `json:"issuance"`
	ApprovalRequired        bool                                    `json:"approval_required"`
	selectedProfile         string
	Row                     int                 `json:"row_number"`
	CommonName              string              `json:"common_name"`
	OwnerID                 string              `json:"owner_id"`
	IdentityID              string              `json:"identity_id"`
	IdentityExists          bool                `json:"identity_exists"`
	Target                  switchingWaveTarget `json:"target"`
	IssuerID                string              `json:"issuer_id,omitempty"`
	ImportedFingerprint     string              `json:"imported_fingerprint_sha256"`
	Folder                  string              `json:"folder,omitempty"`
	Application             string              `json:"application,omitempty"`
	WatchStatus             string              `json:"watch_status,omitempty"`
}

type switchingWaveExcluded struct {
	Row    int    `json:"row_number"`
	Reason string `json:"reason"`
	Code   string `json:"code,omitempty"`
}

type switchingWaveTarget struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Connector string `json:"connector"`
}

type switchingWavePreview struct {
	ImportID     string                  `json:"import_id"`
	Name         string                  `json:"name"`
	IssuerID     string                  `json:"issuer_id,omitempty"`
	Issuer       *endpointIssuerSummary  `json:"issuer,omitempty"`
	Rows         []switchingWaveRowPlan  `json:"rows"`
	Excluded     []switchingWaveExcluded `json:"excluded"`
	StopRenewing []string                `json:"stop_renewing"`
	Digest       string                  `json:"digest"`
}

func decodeSwitchingWaveRequest(r *http.Request) (switchingWaveRequest, error) {
	var req switchingWaveRequest
	if err := decodeJSON(r, &req); err != nil {
		return req, errWithStatus(http.StatusBadRequest, err)
	}
	req.Name, req.IssuerID = strings.TrimSpace(req.Name), strings.TrimSpace(req.IssuerID)
	if req.Issuer != nil {
		req.Issuer.Source = strings.TrimSpace(req.Issuer.Source)
		req.Issuer.ID = strings.TrimSpace(req.Issuer.ID)
		if req.IssuerID != "" {
			return req, errStatus(http.StatusBadRequest, "select the signing authority with issuer, or supply the legacy inventory issuer_id alone")
		}
	}
	if req.Name == "" || len(req.Name) > 200 {
		return req, errStatus(http.StatusBadRequest, "name is required (at most 200 characters)")
	}
	if len(req.Assignments) == 0 {
		return req, errStatus(http.StatusBadRequest,
			"assignments are required: each row the wave moves, with the deployment target its replacement goes to")
	}
	if len(req.Assignments) > maxSwitchingWaveRows {
		return req, errStatus(http.StatusBadRequest, fmt.Sprintf("a wave moves at most %d rows", maxSwitchingWaveRows))
	}
	for i := range req.Assignments {
		req.Assignments[i].TargetID = strings.TrimSpace(req.Assignments[i].TargetID)
		req.Assignments[i].ProfileName = strings.TrimSpace(req.Assignments[i].ProfileName)
		if req.Assignments[i].Row <= 0 || req.Assignments[i].TargetID == "" {
			return req, errStatus(http.StatusBadRequest, "each assignment names a row_number and a target_id")
		}
	}
	return req, nil
}

// planSwitchingWave works out what a wave would move, against the import, the
// live waves, the inventory, the targets and trstctl's identities as they are
// now.
func (a *API) planSwitchingWave(ctx context.Context, tenantID, importID string, req switchingWaveRequest, resumingWaveID string) (switchingWavePreview, map[string]store.DeploymentTarget, error) {
	imp, err := a.store.GetSwitchingImport(ctx, tenantID, importID)
	if err != nil {
		return switchingWavePreview{}, nil, switchingImportNotFound(err)
	}
	if imp.Status != "completed" {
		return switchingWavePreview{}, nil, errStatus(http.StatusConflict, "the import is still being applied; plan a wave once it completes")
	}
	var observed store.Certificate
	if imp.AccountOrder != nil {
		if req.Issuer == nil {
			return switchingWavePreview{}, nil, errStatus(http.StatusBadRequest, "choose the signing authority explicitly before transferring a CA order")
		}
		observed, _, err = a.resolveSwitchingAccountOrder(ctx, tenantID, *imp.AccountOrder)
		if err != nil {
			return switchingWavePreview{}, nil, err
		}
	}
	if req.IssuerID != "" {
		if _, err := a.store.GetIssuer(ctx, tenantID, req.IssuerID); err != nil {
			return switchingWavePreview{}, nil, errStatus(http.StatusBadRequest, "issuer_id names no issuer of this tenant")
		}
	}
	numbers := make([]int, 0, len(req.Assignments))
	for _, as := range req.Assignments {
		numbers = append(numbers, as.Row)
	}
	rows, err := a.store.SwitchingImportRowsForWave(ctx, tenantID, importID, numbers, "", "", "", len(numbers)+1)
	if err != nil {
		return switchingWavePreview{}, nil, err
	}
	byNumber := make(map[int]store.SwitchingImportRow, len(rows))
	for _, row := range rows {
		byNumber[row.Row] = row
	}
	live, err := a.store.LiveSwitchingWaveRows(ctx, tenantID, importID)
	if err != nil {
		return switchingWavePreview{}, nil, err
	}
	out := switchingWavePreview{ImportID: importID, Name: req.Name, IssuerID: req.IssuerID,
		Rows: []switchingWaveRowPlan{}, Excluded: []switchingWaveExcluded{}, StopRenewing: []string{}}
	if req.Issuer != nil {
		selected, err := a.resolveEndpointIssuer(ctx, tenantID, *req.Issuer)
		if err != nil {
			return switchingWavePreview{}, nil, err
		}
		out.Issuer = &selected
	}
	targets := map[string]store.DeploymentTarget{}
	centralKeygenAllowed, err := a.store.ControlPlaneKeygenAllowed(ctx, tenantID)
	if err != nil {
		return switchingWavePreview{}, nil, err
	}
	seenRow, seenTarget := map[int]bool{}, map[string]int{}
	for _, as := range req.Assignments {
		exclude := func(reason string) {
			out.Excluded = append(out.Excluded, switchingWaveExcluded{Row: as.Row, Reason: reason})
		}
		row, ok := byNumber[as.Row]
		switch {
		case seenRow[as.Row]:
			exclude("the row is assigned twice in this wave")
			continue
		case !ok:
			exclude("the import has no such row")
			continue
		}
		seenRow[as.Row] = true
		switch {
		case row.Outcome == "expired":
			exclude("the row is expired: " + row.Reason)
			continue
		case row.SourceRoute != nil && row.SourceRoute.InventoryOnly:
			out.Excluded = append(out.Excluded, switchingWaveExcluded{Row: as.Row, Code: "source_route_unresolved", Reason: "This certificate can be watched. Stage its verified CA account order and review the owner, approval policy and destination to transfer renewal."})
			continue
		case row.Outcome != "mapped" && row.Outcome != "mapped_with_gaps":
			exclude("the row is " + row.Outcome + ": " + row.Reason)
			continue
		case row.AppliedAt == nil:
			exclude("the row is not applied yet")
			continue
		case imp.AccountOrder != nil && (row.Row != 1 || !row.Linked || row.CertificateID != observed.ID || row.Fingerprint != observed.Fingerprint || row.OwnerID != imp.AccountOrder.OwnerID):
			exclude("the staged row no longer matches the reviewed account certificate and owner")
			continue
		case row.Linked && imp.AccountOrder == nil:
			exclude("the certificate was already in the inventory before the import; manage it where it is")
			continue
		case row.CommonName == "":
			exclude("the export names no common name for the replacement")
			continue
		case row.OwnerID == "":
			exclude("the row has no owner; assign one before moving its renewal")
			continue
		}
		if w, ok := live[row.Row]; ok && w.WaveID != resumingWaveID {
			exclude("the row is already in live wave " + w.WaveID)
			continue
		}
		names, err := switchkit.RenewalDNSNames(row.CommonName, row.Fingerprint, row.SANs, row.CertificateDER)
		if err != nil {
			exclude(err.Error())
			continue
		}
		target, ok := targets[as.TargetID]
		if !ok {
			target, err = a.store.GetDeploymentTarget(ctx, tenantID, as.TargetID)
			if store.IsNotFound(err) {
				exclude("target " + as.TargetID + " is no deployment target of this tenant")
				continue
			} else if err != nil {
				return switchingWavePreview{}, nil, err
			}
			targets[as.TargetID] = target
		}
		if !target.Enabled {
			exclude("target " + target.Name + " is disabled")
			continue
		}
		origin := custody.OriginControlPlane
		switch {
		case custody.TargetGeneratesKeyOnAppliance(target.Type, target.Config):
			origin = custody.OriginAppliance
		case custody.TargetGeneratesKeyOnHost(target.Type, target.Config):
			origin = custody.OriginHostAgent
		case !centralKeygenAllowed:
			out.Excluded = append(out.Excluded, switchingWaveExcluded{Row: as.Row, Code: "control_plane_keygen_off",
				Reason: "This destination needs the control plane to generate the replacement key. Tenant policy disables that. Choose a destination that generates its own key, or ask a tenant administrator to review key generation settings."})
			continue
		}
		if (origin == custody.OriginHostAgent || origin == custody.OriginAppliance) && len(names)+1 > custody.MaxAgentCSRNames {
			exclude(fmt.Sprintf("this destination accepts up to %d DNS names with a common name; the imported certificate has %d", custody.MaxAgentCSRNames-1, len(names)))
			continue
		}
		if first, used := seenTarget[target.ID]; used {
			exclude(fmt.Sprintf("target %s is assigned to row %d in this wave; a target carries one identity", target.Name, first))
			continue
		}
		identityID := orchestrator.SwitchingRowIdentityID(tenantID, importID, row.Row)
		if others, err := a.store.OtherActiveIdentitiesOnTarget(ctx, tenantID, target.ID, identityID); err != nil {
			return switchingWavePreview{}, nil, err
		} else if len(others) > 0 {
			exclude("target " + target.Name + " already carries active identity " + others[0])
			continue
		}
		plan := switchingWaveRowPlan{DNSNames: names, Row: row.Row, CommonName: row.CommonName, OwnerID: row.OwnerID, IdentityID: identityID, KeyOrigin: origin,
			Target:   switchingWaveTarget{ID: target.ID, Name: target.Name, Connector: target.Type},
			IssuerID: req.IssuerID, ImportedFingerprint: row.Fingerprint, Folder: row.Folder, Application: row.Application,
			WatchStatus: row.WatchStatus}
		if name, other, err := a.store.ConflictingSwitchingIdentity(ctx, tenantID, identityID, names); err != nil {
			return switchingWavePreview{}, nil, err
		} else if other != "" {
			exclude("trstctl already manages " + name + " as identity " + other)
			continue
		}
		var existing *identityResponse
		rowIssuer := endpointIssuerSummary{Source: store.PlatformIssuerSource, ID: store.PlatformIssuerID}
		if out.Issuer != nil {
			rowIssuer = *out.Issuer
		}
		if ident, err := a.store.GetIdentity(ctx, tenantID, identityID); err == nil {
			response, err := a.observedIdentity(ctx, tenantID, ident)
			if err != nil {
				return switchingWavePreview{}, nil, err
			}
			existing = &response
			if out.Issuer == nil && len(ident.Attributes) > 0 {
				var attrs identityApplicationAttributes
				if err := json.Unmarshal(ident.Attributes, &attrs); err != nil {
					return switchingWavePreview{}, nil, err
				}
				if attrs.Source != "" {
					rowIssuer.Source, rowIssuer.ID = attrs.Source, attrs.IssuerID
				}
			}
			// A row moved before keeps its identity and that identity's issuer.
			plan.IdentityExists = true
			plan.IssuerID = ""
			if ident.IssuerID != nil {
				plan.IssuerID = *ident.IssuerID
			}
			if req.IssuerID != "" && req.IssuerID != plan.IssuerID {
				exclude("the issuer selected for this wave differs from the retained identity's issuer; review the identity before resuming renewal")
				continue
			}
			if ident.OwnerID != row.OwnerID {
				exclude("trstctl's identity for this row belongs to another owner now")
				continue
			}
			if out.Issuer != nil && !waveIdentityUsesAuthority(ident, *out.Issuer) {
				exclude("the retained identity uses a different signing authority; review its existing CA before moving renewal")
				continue
			}
		} else if !store.IsNotFound(err) {
			return switchingWavePreview{}, nil, err
		}
		if out.Issuer != nil {
			if err := a.checkEndpointIssuerValidationPrerequisites(ctx, tenantID, *out.Issuer, names...); err != nil {
				return switchingWavePreview{}, nil, err
			}
		}
		requirement, err := a.endpointIssuanceRequirement(ctx, tenantID, existing, as.ProfileName)
		if err == nil && requirement.ProfileName != "" && out.Issuer == nil && rowIssuer.Source == endpointIssuerExternal {
			rowIssuer, err = a.resolveEndpointIssuer(ctx, tenantID, endpointIssuerRequest{Source: rowIssuer.Source, ID: rowIssuer.ID})
		}
		if err == nil {
			err = a.validateEndpointProfileMetadata(ctx, tenantID, names, rowIssuer, requirement)
		}
		if err != nil {
			var inactive *orchestrator.ProfileNotActiveError
			var refusal *apiError
			if errors.As(err, &inactive) || (errors.As(err, &refusal) && (refusal.status == http.StatusConflict || refusal.status == http.StatusUnprocessableEntity)) {
				exclude(err.Error())
				continue
			}
			return switchingWavePreview{}, nil, err
		}
		if source := row.SourceRoute; source != nil {
			var detail string
			switch {
			case source.Conflict:
				detail = "Duplicate rows disagree on the source policy, CA account or deployment target. Correct the source export and import it again."
			case (source.PolicyNamed || source.Policy != "") && as.ProfileName == "":
				detail = "Choose the issuance profile that will replace the named source policy."
			case (source.CAAccountNamed || source.CAAccount != "") && out.Issuer == nil:
				detail = "Choose the signing authority that will replace the named source CA account."
			}
			if detail != "" {
				out.Excluded = append(out.Excluded, switchingWaveExcluded{Row: as.Row, Code: "source_route_unresolved", Reason: detail})
				continue
			}
			plan.SourceRoute = source
		}
		plan.ProposedProfile = row.Profile
		plan.selectedProfile = as.ProfileName
		plan.Issuance = requirement.IssuanceBinding()
		plan.ApprovalRequired = a.gate.RequireApproval || requirement.RequiresApproval
		plan.CutoverApprovalRequired = row.CutoverApprovalRequired
		if row.CutoverApprovalRequired != nil && *row.CutoverApprovalRequired && !plan.ApprovalRequired {
			out.Excluded = append(out.Excluded, switchingWaveExcluded{Row: as.Row, Code: "imported_approval_required",
				Reason: "The source export requires approval before transferring renewal. Choose an issuance profile that requires approval, then preview again."})
			continue
		}
		seenTarget[target.ID] = row.Row
		out.Rows = append(out.Rows, plan)
	}
	sort.Slice(out.Rows, func(i, j int) bool { return out.Rows[i].Row < out.Rows[j].Row })
	sort.Slice(out.Excluded, func(i, j int) bool { return out.Excluded[i].Row < out.Excluded[j].Row })
	for _, p := range out.Rows {
		out.StopRenewing = append(out.StopRenewing, p.ImportedFingerprint)
	}
	h := []string{importID, req.IssuerID, req.Name}
	if out.Issuer != nil {
		h = append(h, "signing_authority", out.Issuer.Source, out.Issuer.ID, out.Issuer.Name)
	}
	for _, p := range out.Rows {
		h = append(h, strconv.Itoa(p.Row), p.IdentityID, p.Target.ID, targets[p.Target.ID].RevisionID, p.ImportedFingerprint,
			p.CommonName, p.OwnerID, p.IssuerID)
		if len(p.DNSNames) > 1 {
			h = append(h, "dns_names", strconv.Itoa(len(p.DNSNames)))
			h = append(h, p.DNSNames...)
		}
		if p.SourceRoute != nil {
			h = append(h, "source_route", p.SourceRoute.Policy, p.SourceRoute.CAAccount, p.SourceRoute.DeploymentTarget, strconv.FormatBool(p.SourceRoute.PolicyNamed), strconv.FormatBool(p.SourceRoute.CAAccountNamed))
		}
		if p.CutoverApprovalRequired != nil {
			h = append(h, "imported_cutover_approval", strconv.FormatBool(*p.CutoverApprovalRequired))
		}
		// Unprofiled, single-operator waves keep their existing digest so an
		// interrupted legacy cutover using the default lifetime can resume.
		if p.selectedProfile != "" || p.Issuance.ProfileName != "" || p.ApprovalRequired {
			h = append(h, "issuance_policy", p.selectedProfile, p.Issuance.ProfileName,
				p.Issuance.ProfileID, strconv.Itoa(p.Issuance.ProfileVersion), p.Issuance.ProfileSpecDigest,
				strconv.FormatInt(p.Issuance.RequestedTTLSeconds, 10), strconv.FormatInt(p.Issuance.EffectiveTTLSeconds, 10),
				strconv.FormatBool(p.ApprovalRequired))
		}
	}
	out.Digest = "sha256:" + crypto.SHA256Hex([]byte(strings.Join(h, "\x00")))
	return out, targets, nil
}

func waveIdentityUsesAuthority(ident store.Identity, selected endpointIssuerSummary) bool {
	var attrs identityApplicationAttributes
	if len(ident.Attributes) != 0 && json.Unmarshal(ident.Attributes, &attrs) != nil {
		return false
	}
	if attrs.Source == "" && attrs.IssuerID == "" {
		return selected.Source == store.PlatformIssuerSource && selected.ID == store.PlatformIssuerID
	}
	return attrs.Source == selected.Source && attrs.IssuerID == selected.ID
}

func (a *API) previewSwitchingWave(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	req, err := decodeSwitchingWaveRequest(r)
	if err != nil {
		a.writeError(w, err)
		return
	}
	plan, _, err := a.planSwitchingWave(r.Context(), tenantID, r.PathValue("id"), req, "")
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, plan)
}

//trstctl:mutation
func (a *API) cutOverSwitchingWave(w http.ResponseWriter, r *http.Request) {
	if err := a.checkReviewedAccount(r); err != nil {
		a.writeError(w, err)
		return
	}
	importID, key := r.PathValue("id"), r.Header.Get("Idempotency-Key")
	a.mutate(w, r, key, func(ctx context.Context, tenantID string) (int, any, error) {
		if err := requireEndpointIssuancePermission(ctx, tenantID); err != nil {
			return 0, nil, err
		}
		req, err := decodeSwitchingWaveRequest(r)
		if err != nil {
			return 0, nil, err
		}
		if req.PreviewDigest == "" {
			return 0, nil, errStatus(http.StatusBadRequest, "preview_digest is required: preview the wave, review it, then cut over that digest")
		}
		return a.withSwitchingWaveLock(ctx, tenantID, func() (int, any, error) {
			return a.applySwitchingWave(ctx, tenantID, importID, key, req)
		})
	})
}

func (a *API) withSwitchingWaveLock(ctx context.Context, tenantID string, fn func() (int, any, error)) (int, any, error) {
	var status int
	var response any
	err := a.store.WithSwitchingWaveLock(ctx, tenantID, func() error {
		var err error
		status, response, err = fn()
		return err
	})
	return status, response, err
}

func (a *API) applySwitchingWave(ctx context.Context, tenantID, importID, key string, req switchingWaveRequest) (int, any, error) {
	principal, _ := ctx.Value(principalCtxKey).(authz.Principal)
	waveID := orchestrator.SwitchingWaveID(tenantID, importID, key+"\x00"+req.PreviewDigest)
	existing, err := a.store.GetSwitchingWave(ctx, tenantID, waveID)
	switch {
	case err == nil && (existing.Status != "cut_over" || existing.CreatedBy != principal.Subject):
		return 0, nil, errStatus(http.StatusConflict, "the original cutover cannot resume after rollback or under a different operator")
	case err != nil && !errors.Is(err, store.ErrSwitchingWaveNotFound):
		return 0, nil, err
	}
	if err == nil {
		return a.executeSwitchingWave(ctx, tenantID, importID, waveID, key, req, &existing)
	}
	return a.executeSwitchingWave(ctx, tenantID, importID, waveID, key, req, nil)
}

func (a *API) executeSwitchingWave(ctx context.Context, tenantID, importID, waveID, rowKey string, req switchingWaveRequest, existing *store.SwitchingWave) (int, any, error) {
	principal, _ := ctx.Value(principalCtxKey).(authz.Principal)
	if existing != nil && existing.CompletedAt != nil {
		view, err := a.switchingWaveDetail(ctx, tenantID, waveID)
		return http.StatusCreated, view, err
	}
	reviewed := req.Issuer != nil && (existing == nil || len(existing.ReviewedAssignments) > 0)
	if reviewed {
		rowKey = "switching-wave:" + waveID
	}
	// Recheck the current owner, target revision, CA and live assignments.
	// Only this command's own reservation can survive a process restart.
	plan, targets, err := a.planSwitchingWave(ctx, tenantID, importID, req, waveID)
	if err != nil {
		return 0, nil, err
	}
	if plan.Digest != req.PreviewDigest {
		return 0, nil, errStatus(http.StatusConflict, "the rows, live waves, identities, targets, issuer or issuance policy changed since the preview; preview again")
	}
	if len(plan.Rows) == 0 {
		return 0, nil, errStatus(http.StatusBadRequest, "the wave moves no rows; every selected row is excluded")
	}
	if existing == nil {
		if err := a.reserveSwitchingWave(ctx, tenantID, waveID, req, plan, principal.Subject); err != nil {
			return 0, nil, err
		}
	}
	reason := "switching wave " + req.Name
	for _, p := range plan.Rows {
		target := targets[p.Target.ID]
		var issuer *string
		if p.IssuerID != "" {
			id := p.IssuerID
			issuer = &id
		}
		attrs := map[string]any{"switching_import_id": importID, "switching_row": p.Row}
		if p.selectedProfile != "" {
			attrs["profile_name"] = p.selectedProfile
		}
		if plan.Issuer != nil {
			attrs["issuing_authority_source"] = plan.Issuer.Source
			attrs["issuing_authority_id"] = plan.Issuer.ID
			attrs["issuing_authority_name"] = plan.Issuer.Name
			attrs["endpoint_preview_sha256"] = strings.TrimPrefix(plan.Digest, "sha256:")
		}
		attributes, err := json.Marshal(attrs)
		if err != nil {
			return 0, nil, err
		}
		ident, err := a.orch.EnsureIdentity(ctx, tenantID, p.IdentityID, store.Identity{Kind: store.KindX509Certificate,
			Name: p.CommonName, OwnerID: p.OwnerID, IssuerID: issuer, Attributes: attributes})
		if err != nil {
			return 0, nil, err
		}
		if plan.Issuer != nil && !waveIdentityUsesAuthority(ident, *plan.Issuer) {
			return 0, nil, errStatus(http.StatusConflict, "the identity's signing authority changed after preview; review it before resuming renewal")
		}
		if boundTargetID(ident) != target.ID {
			if ident, err = a.orch.BindIdentityDeploymentTarget(ctx, tenantID, ident.ID, target); err != nil {
				return 0, nil, err
			}
		}
		if _, paused := store.IdentityRenewalPauses(ident.Attributes)[target.ID]; paused {
			if err := a.orch.ResumeIdentityRenewal(ctx, tenantID, ident.ID, target.ID); err != nil {
				return 0, nil, err
			}
		}
		if ident.Status == string(orchestrator.StateRequested) {
			// The ordinary issuance command: its approval gate and profile
			// policy apply to a wave exactly as to any other issuance.
			status, body, err := a.executeIdentityTransition(ctx, tenantID, principal, ident.ID,
				transitionRequest{To: string(orchestrator.StateIssued), Reason: reason}, rowKey+":row:"+strconv.Itoa(p.Row),
				endpointBindingPreviewResponse{Issuance: p.Issuance, ApprovalRequired: p.ApprovalRequired})
			if err != nil {
				return 0, nil, err
			}
			if status >= http.StatusBadRequest {
				return status, body, nil
			}
		}
	}
	if reviewed {
		if err := a.orch.RecordSwitchingWaveCompleted(ctx, tenantID, waveID); err != nil {
			return 0, nil, err
		}
	}
	view, err := a.switchingWaveDetail(ctx, tenantID, waveID)
	return http.StatusCreated, view, err
}

func (a *API) reserveSwitchingWave(ctx context.Context, tenantID, id string, req switchingWaveRequest, plan switchingWavePreview, subject string) error {
	wave := projections.SwitchingWaveCutOver{WaveID: id, ImportID: plan.ImportID, Name: req.Name, IssuerID: req.IssuerID,
		PreviewDigest: plan.Digest, CreatedBy: subject}
	for _, row := range plan.Rows {
		wave.Rows = append(wave.Rows, store.SwitchingWaveRow{Row: row.Row, IdentityID: row.IdentityID, TargetID: row.Target.ID, ImportedFingerprint: row.ImportedFingerprint})
	}
	if plan.Issuer == nil {
		return a.orch.RecordSwitchingWaveCutOver(ctx, tenantID, wave, nil)
	}
	review := projections.SwitchingWaveCutOverWithReview{SwitchingWaveCutOverAtAuthority: projections.SwitchingWaveCutOverAtAuthority{
		SwitchingWaveCutOver: wave, Authority: store.SwitchingWaveAuthority{Source: plan.Issuer.Source, ID: plan.Issuer.ID},
	}}
	for _, row := range plan.Rows {
		review.Assignments = append(review.Assignments, store.SwitchingWaveAssignment{Row: row.Row, TargetID: row.Target.ID, ProfileName: row.selectedProfile})
	}
	return a.orch.RecordReviewedSwitchingWave(ctx, tenantID, review)
}

//trstctl:mutation
func (a *API) resumeSwitchingWave(w http.ResponseWriter, r *http.Request) {
	if err := a.checkReviewedAccount(r); err != nil {
		a.writeError(w, err)
		return
	}
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	if err := requireEndpointIssuancePermission(r.Context(), tenantID); err != nil {
		a.writeError(w, err)
		return
	}
	a.mutate(w, r, r.Header.Get("Idempotency-Key"), func(ctx context.Context, tenantID string) (int, any, error) {
		var req struct {
			PreviewDigest string `json:"preview_digest"`
		}
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		return a.withSwitchingWaveLock(ctx, tenantID, func() (int, any, error) {
			wave, err := a.store.GetSwitchingWave(ctx, tenantID, r.PathValue("id"))
			if err != nil {
				return 0, nil, switchingWaveNotFound(err)
			}
			principal, _ := ctx.Value(principalCtxKey).(authz.Principal)
			if wave.CreatedBy != principal.Subject {
				return 0, nil, errStatus(http.StatusForbidden, "only the operator who reviewed this handoff can resume it")
			}
			if wave.Status != "cut_over" || len(wave.ReviewedAssignments) == 0 || req.PreviewDigest != wave.PreviewDigest {
				return 0, nil, errStatus(http.StatusConflict, "the receipt does not support this continuation; review its current state and original request")
			}
			command := switchingWaveRequest{Name: wave.Name, PreviewDigest: wave.PreviewDigest, Assignments: wave.ReviewedAssignments,
				Issuer: &endpointIssuerRequest{Source: wave.Authority.Source, ID: wave.Authority.ID}}
			status, result, err := a.executeSwitchingWave(ctx, tenantID, wave.ImportID, wave.ID, "", command, &wave)
			if status == http.StatusCreated {
				status = http.StatusOK
			}
			return status, result, err
		})
	})
}

// boundTargetID is the deployment target an identity is bound to.
func boundTargetID(ident store.Identity) string {
	var attrs map[string]any
	if len(ident.Attributes) == 0 || json.Unmarshal(ident.Attributes, &attrs) != nil {
		return ""
	}
	id, _ := attrs["deployment_target_id"].(string)
	return strings.TrimSpace(id)
}

type switchingWaveRowView struct {
	SourceRoute         *switchkit.SourceRoute `json:"source_route,omitempty"`
	ReviewedProfile     string                 `json:"reviewed_profile_name,omitempty"`
	Row                 int                    `json:"row_number"`
	IdentityID          string                 `json:"identity_id"`
	IdentityStatus      string                 `json:"identity_status"`
	TargetID            string                 `json:"target_id"`
	RenewalPaused       bool                   `json:"renewal_paused"`
	ImportedFingerprint string                 `json:"imported_fingerprint_sha256"`
	TrstctlFingerprints []string               `json:"trstctl_fingerprints_sha256"`
	WatchStatus         string                 `json:"watch_status,omitempty"`
	Live                bool                   `json:"live"`
}

type switchingWaveView struct {
	ID             string                        `json:"id"`
	ImportID       string                        `json:"import_id"`
	Name           string                        `json:"name"`
	Status         string                        `json:"status"`
	Preparing      bool                          `json:"preparing,omitempty"`
	CanResume      bool                          `json:"can_resume,omitempty"`
	IssuerID       string                        `json:"issuer_id,omitempty"`
	Issuer         *store.SwitchingWaveAuthority `json:"issuer,omitempty"`
	PreviewDigest  string                        `json:"preview_digest"`
	CreatedBy      string                        `json:"created_by"`
	CreatedAt      time.Time                     `json:"created_at"`
	RolledBackAt   *time.Time                    `json:"rolled_back_at,omitempty"`
	RolledBackBy   string                        `json:"rolled_back_by,omitempty"`
	RollbackReason string                        `json:"rollback_reason,omitempty"`
	Rows           []switchingWaveRowView        `json:"rows"`
	// Withdrawn counts the queued deploys a rollback withdrew or recalled.
	// Historical rollbacks and active transfers omit this count.
	Withdrawn *int `json:"withdrawn,omitempty"`
}

func switchingWaveNotFound(err error) error {
	if errors.Is(err, store.ErrSwitchingWaveNotFound) {
		return errStatus(http.StatusNotFound, "switching wave not found")
	}
	return err
}

func (a *API) switchingWaveDetail(ctx context.Context, tenantID, waveID string) (switchingWaveView, error) {
	wave, err := a.store.GetSwitchingWave(ctx, tenantID, waveID)
	if err != nil {
		return switchingWaveView{}, switchingWaveNotFound(err)
	}
	rows, err := a.store.ListSwitchingWaveRows(ctx, tenantID, waveID)
	if err != nil {
		return switchingWaveView{}, err
	}
	ids := make([]string, 0, len(rows))
	numbers := make([]int, 0, len(rows))
	for _, r := range rows {
		ids = append(ids, r.IdentityID)
		numbers = append(numbers, r.Row)
	}
	issued, err := a.store.TrstctlFingerprintsForIdentities(ctx, tenantID, ids)
	if err != nil {
		return switchingWaveView{}, err
	}
	imported, err := a.store.SwitchingImportRowsForWave(ctx, tenantID, wave.ImportID, numbers, "", "", "", len(numbers)+1)
	if err != nil {
		return switchingWaveView{}, err
	}
	importByRow := make(map[int]store.SwitchingImportRow, len(imported))
	for _, r := range imported {
		importByRow[r.Row] = r
	}
	view := switchingWaveView{ID: wave.ID, ImportID: wave.ImportID, Name: wave.Name, Status: wave.Status,
		IssuerID: wave.IssuerID, PreviewDigest: wave.PreviewDigest, CreatedBy: wave.CreatedBy, CreatedAt: wave.CreatedAt,
		RolledBackAt: wave.RolledBackAt, RolledBackBy: wave.RolledBackBy, RollbackReason: wave.RollbackReason, Withdrawn: wave.Withdrawn,
		Rows: make([]switchingWaveRowView, 0, len(rows))}
	if wave.Authority.Source != "" {
		view.Issuer = &wave.Authority
	}
	profiles := make(map[int]string, len(wave.ReviewedAssignments))
	for _, a := range wave.ReviewedAssignments {
		profiles[a.Row] = a.ProfileName
	}
	principal, _ := ctx.Value(principalCtxKey).(authz.Principal)
	scope := authz.Scope{TenantID: tenantID}
	view.Preparing = wave.Status == "cut_over" && len(wave.ReviewedAssignments) > 0 && wave.CompletedAt == nil
	view.CanResume = view.Preparing && principal.Subject == wave.CreatedBy && principal.Can(authz.ConnectorsWrite, scope) && principal.Can(authz.CertsIssue, scope)
	for _, r := range rows {
		row := switchingWaveRowView{Row: r.Row, IdentityID: r.IdentityID, TargetID: r.TargetID, ReviewedProfile: profiles[r.Row], ImportedFingerprint: r.ImportedFingerprint,
			TrstctlFingerprints: issued[r.IdentityID], WatchStatus: importByRow[r.Row].WatchStatus, SourceRoute: importByRow[r.Row].SourceRoute, Live: r.Live}
		if row.TrstctlFingerprints == nil {
			row.TrstctlFingerprints = []string{}
		}
		if ident, err := a.store.GetIdentity(ctx, tenantID, r.IdentityID); err == nil {
			row.IdentityStatus = ident.Status
			_, row.RenewalPaused = store.IdentityRenewalPauses(ident.Attributes)[r.TargetID]
		} else if !store.IsNotFound(err) {
			return switchingWaveView{}, err
		}

		view.Rows = append(view.Rows, row)
	}
	return view, nil
}

func (a *API) listSwitchingWaves(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	importID := r.PathValue("id")
	if _, err := a.store.GetSwitchingImport(r.Context(), tenantID, importID); err != nil {
		a.writeError(w, switchingImportNotFound(err))
		return
	}
	waves, err := a.store.ListSwitchingWaves(r.Context(), tenantID, importID)
	if err != nil {
		a.writeError(w, err)
		return
	}
	items := make([]switchingWaveView, 0, len(waves))
	for _, wave := range waves {
		view, err := a.switchingWaveDetail(r.Context(), tenantID, wave.ID)
		if err != nil {
			a.writeError(w, err)
			return
		}
		items = append(items, view)
	}
	a.writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (a *API) getSwitchingWave(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	view, err := a.switchingWaveDetail(r.Context(), tenantID, r.PathValue("id"))
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, view)
}

type switchingWaveRollbackRequest struct {
	Reason string `json:"reason"`
}

//trstctl:mutation
func (a *API) rollbackSwitchingWave(w http.ResponseWriter, r *http.Request) {
	if err := a.checkReviewedAccount(r); err != nil {
		a.writeError(w, err)
		return
	}
	waveID := r.PathValue("id")
	a.mutate(w, r, r.Header.Get("Idempotency-Key"), func(ctx context.Context, tenantID string) (int, any, error) {
		var req switchingWaveRollbackRequest
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		req.Reason = strings.TrimSpace(req.Reason)
		if req.Reason == "" || len(req.Reason) > 200 {
			return 0, nil, errStatus(http.StatusBadRequest, "reason is required (at most 200 characters)")
		}
		return a.withSwitchingWaveLock(ctx, tenantID, func() (int, any, error) {
			return a.undoSwitchingWave(ctx, tenantID, waveID, req)
		})
	})
}

func (a *API) undoSwitchingWave(ctx context.Context, tenantID, waveID string, req switchingWaveRollbackRequest) (int, any, error) {
	wave, err := a.store.GetSwitchingWave(ctx, tenantID, waveID)
	if err != nil {
		return 0, nil, switchingWaveNotFound(err)
	}
	if wave.Status != "cut_over" {
		return 0, nil, errStatus(http.StatusConflict, "the wave is already rolled back")
	}
	rows, err := a.store.ListSwitchingWaveRows(ctx, tenantID, waveID)
	if err != nil {
		return 0, nil, err
	}
	// Nothing is touched while an issuance or a renewal is in flight: its
	// certificate would land after the rollback and deploy on its own.
	identities := make([]string, 0, len(rows))
	for _, row := range rows {
		identities = append(identities, row.IdentityID)
	}
	busy, err := a.store.IdentitiesWithIssuanceOrRenewalInFlight(ctx, tenantID, identities)
	if err != nil {
		return 0, nil, err
	}
	if len(busy) > 0 {
		return 0, nil, errStatus(http.StatusConflict, fmt.Sprintf(
			"identity %s has an issuance or renewal in flight; roll the wave back once it settles (nothing was changed)", busy[0]))
	}
	principal, _ := ctx.Value(principalCtxKey).(authz.Principal)
	reason := "switching wave " + wave.Name + " rolled back: " + req.Reason
	withdrawn := 0
	for _, row := range rows {
		if _, err := a.store.GetIdentity(ctx, tenantID, row.IdentityID); store.IsNotFound(err) {
			// The move stopped after reserving this row and before creating
			// its identity. It has no issuance or deployment to withdraw.
			continue
		} else if err != nil {
			return 0, nil, err
		}
		cancelled, err := a.orch.CancelConnectorTargetWork(ctx, tenantID, orchestrator.CancelConnectorWorkRequest{
			TargetID: row.TargetID, IdentityID: row.IdentityID, Reason: reason, RequestedBy: principal.Subject})
		if err != nil {
			return 0, nil, err
		}
		withdrawn += len(cancelled.Withdrawn) + len(cancelled.Recalled)
		if err := a.orch.PauseIdentityRenewal(ctx, tenantID, row.IdentityID, row.TargetID, reason); err != nil {
			return 0, nil, err
		}
	}
	// The scheduler queues no renewal of a paused identity; one it queued
	// while the pauses were being recorded holds the rollback, with the
	// renewals now paused, until it settles.
	if busy, err = a.store.IdentitiesWithIssuanceOrRenewalInFlight(ctx, tenantID, identities); err != nil {
		return 0, nil, err
	} else if len(busy) > 0 {
		return 0, nil, errStatus(http.StatusConflict, fmt.Sprintf(
			"a renewal of identity %s started while the wave was rolling back; its renewals are paused now, so retry the rollback once it settles", busy[0]))
	}
	rolled := projections.SwitchingWaveRolledBackWithCount{
		SwitchingWaveRolledBack: projections.SwitchingWaveRolledBack{WaveID: waveID, Reason: req.Reason, RolledBackBy: principal.Subject},
		Withdrawn:               withdrawn,
	}
	if err := a.orch.RecordSwitchingWaveRolledBack(ctx, tenantID, rolled); err != nil {
		return 0, nil, err
	}
	view, err := a.switchingWaveDetail(ctx, tenantID, waveID)
	return http.StatusOK, view, err
}

func switchingWaveSchemas() map[string]*Schema {
	str := func() *Schema { return &Schema{Type: "string"} }
	integer := func() *Schema { return &Schema{Type: "integer"} }
	boolean := func() *Schema { return &Schema{Type: "boolean"} }
	ts := func() *Schema { return &Schema{Type: "string", Format: "date-time"} }
	list := func(item *Schema) *Schema { return &Schema{Type: "array", Items: item} }
	object := func(props map[string]*Schema, required ...string) *Schema {
		return &Schema{Type: "object", Properties: props, Required: required}
	}
	target := object(map[string]*Schema{"id": str(), "name": str(), "connector": str()}, "id", "name", "connector")
	plan := object(map[string]*Schema{"dns_names": list(str()), "row_number": integer(), "common_name": str(), "owner_id": str(), "identity_id": str(),
		"source_route": ref("SwitchingSourceRoute"), "cutover_approval_required": boolean(), "identity_exists": boolean(), "target": target, "issuer_id": str(), "imported_fingerprint_sha256": str(), "folder": str(),
		"application": str(), "watch_status": str(), "proposed_profile": str(), "approval_required": boolean(), "key_origin": str(),
		"issuance": object(map[string]*Schema{
			"profile_name": str(), "profile_id": {Type: "string", Format: "uuid"}, "profile_version": integer(),
			"profile_spec_digest": str(), "requested_ttl_seconds": integer(), "effective_ttl_seconds": integer(),
		}, "requested_ttl_seconds", "effective_ttl_seconds")},
		"row_number", "common_name", "owner_id", "identity_id", "identity_exists", "target", "imported_fingerprint_sha256", "issuance", "approval_required", "key_origin", "dns_names")
	excluded := object(map[string]*Schema{"row_number": integer(), "reason": str(), "code": str()}, "row_number", "reason")
	row := object(map[string]*Schema{"source_route": ref("SwitchingSourceRoute"), "reviewed_profile_name": str(), "row_number": integer(), "identity_id": str(), "target_id": str(), "identity_status": str(),
		"renewal_paused":              boolean(),
		"imported_fingerprint_sha256": str(), "trstctl_fingerprints_sha256": list(str()), "watch_status": str(), "live": boolean()},
		"row_number", "identity_id", "target_id", "identity_status", "renewal_paused", "imported_fingerprint_sha256",
		"trstctl_fingerprints_sha256", "live")
	wave := object(map[string]*Schema{"id": str(), "import_id": str(), "name": str(),
		"status": {Type: "string", Enum: []string{"cut_over", "rolled_back"}}, "issuer_id": str(), "issuer": ref("EndpointIssuer"),
		"preview_digest": str(), "created_by": str(), "created_at": ts(), "rolled_back_at": ts(), "rolled_back_by": str(),
		"preparing": boolean(), "can_resume": boolean(), "rollback_reason": str(), "rows": list(row), "withdrawn": integer()},
		"id", "import_id", "name", "status", "preview_digest", "created_by", "created_at", "rows")
	return map[string]*Schema{
		"SwitchingWaveRequest": object(map[string]*Schema{"name": str(),
			"assignments": list(object(map[string]*Schema{"row_number": integer(), "target_id": str(), "profile_name": str()}, "row_number", "target_id")),
			"issuer_id":   str(), "issuer": ref("EndpointIssuer"), "preview_digest": str()}, "name", "assignments"),
		"SwitchingWavePreview": object(map[string]*Schema{"import_id": str(), "name": str(), "issuer_id": str(), "issuer": ref("EndpointIssuer"),
			"rows": list(plan), "excluded": list(excluded), "stop_renewing": list(str()), "digest": str()},
			"import_id", "name", "rows", "excluded", "stop_renewing", "digest"),
		"SwitchingWave":                wave,
		"SwitchingWaveList":            object(map[string]*Schema{"items": list(wave)}, "items"),
		"SwitchingWaveResumeRequest":   object(map[string]*Schema{"preview_digest": str()}, "preview_digest"),
		"SwitchingWaveRollbackRequest": object(map[string]*Schema{"reason": str()}, "reason"),
	}
}
