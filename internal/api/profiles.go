// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/approval"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/profile"
	"trstctl.com/trstctl/internal/store"
)

// Certificate-profile API (S8.1): versioned CRUD over the issuance profiles. Writes
// require profiles:write (the RA role); reads require profiles:read. A create emits
// a profile.created/updated audit event via the orchestrator.

type profileRequest struct {
	// Preserve the distinction between an omitted legacy precondition and null.
	ExpectedActiveVersion json.RawMessage `json:"expected_active_version,omitempty"`
	Name                  string          `json:"name"`
	Spec                  json.RawMessage `json:"spec"`
}

type profileResponse struct {
	ID        string          `json:"id"`
	Name      string          `json:"name"`
	Version   int             `json:"version"`
	Active    bool            `json:"active"`
	CreatedBy string          `json:"created_by"`
	Spec      json.RawMessage `json:"spec"`
	// EndsAt and Ended say when the rule stops and whether it already has. They are read from
	// the spec, so the list shows them without opening the rule.
	EndsAt *time.Time `json:"ends_at,omitempty"`
	Ended  bool       `json:"ended,omitempty"`
	// UsedBy and IssuingCA are filled in the list for the active version only.
	UsedBy []profileUse `json:"used_by,omitempty"`
	// IdentityCount counts every identity under the rule; used_by links the first of them.
	IdentityCount int    `json:"identity_count,omitempty"`
	IssuingCA     string `json:"issuing_ca,omitempty"`
	// OpenWays says which other rules and ways give the names of a rule that needs approval
	// without a second person. It is filled in the list.
	OpenWays []string `json:"open_ways,omitempty"`
	// Warnings are what the author of a new version should know although it was saved.
	Warnings []string `json:"warnings,omitempty"`
}

type profileApprovalResponse struct {
	ApprovalID string `json:"approval_id"`
	State      string `json:"state"`
	Resource   string `json:"resource"`
	// Code, ApprovalRequestID and ApprovalStatus are the members every answer that waits for a
	// second decision carries.
	Code              string `json:"code"`
	ApprovalRequestID string `json:"approval_request_id"`
	ApprovalStatus    string `json:"approval_status"`
}

func newProfileApprovalResponse(request *approval.Request) profileApprovalResponse {
	return profileApprovalResponse{
		ApprovalID: request.ID, State: string(request.State), Resource: request.Resource,
		Code: "profile_approval_required", ApprovalRequestID: request.ID, ApprovalStatus: string(ApprovalDispositionPending),
	}
}

type profileRestoreRequest struct {
	ExpectedActiveVersion int    `json:"expected_active_version"`
	Reason                string `json:"reason"`
}

func toProfileResponse(r store.ProfileRecord) profileResponse {
	out := profileResponse{ID: r.ID, Name: r.Name, Version: r.Version, Active: r.Active, CreatedBy: r.CreatedBy, Spec: r.Spec}
	var spec profile.CertificateProfile
	if json.Unmarshal(r.Spec, &spec) == nil && spec.EndsAt != nil {
		out.EndsAt = spec.EndsAt
		out.Ended = r.Active && spec.EndedAt(time.Now())
	}
	return out
}

//trstctl:mutation
func (a *API) createProfile(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		var req profileRequest
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		if req.Name == "" || len(req.Spec) == 0 {
			return 0, nil, errStatus(http.StatusBadRequest, "name and spec are required")
		}
		var expected int
		if len(req.ExpectedActiveVersion) != 0 && (json.Unmarshal(req.ExpectedActiveVersion, &expected) != nil || expected < 1) {
			return 0, nil, errStatus(http.StatusBadRequest, "expected_active_version must be a positive integer")
		}
		_, spec, err := profile.Decode(req.Spec)
		if err != nil {
			return 0, nil, errStatusFrom(http.StatusBadRequest, err)
		}
		req.Spec = spec
		if err := profile.ValidateSpec(req.Spec); err != nil {
			return 0, nil, errStatusFrom(http.StatusBadRequest, err)
		}
		if err := a.checkProfileUpstream(ctx, tenantID, req.Spec); err != nil {
			return 0, nil, err
		}
		rec, err := a.orch.CreateProfileAtVersion(ctx, tenantID, req.Name, req.Spec, expected)
		if errors.Is(err, orchestrator.ErrProfileRestoreStale) {
			return 0, nil, errStatus(http.StatusConflict, "The active rule changed. Reopen the current version and compare your draft before submitting it again.")
		}
		if err != nil {
			var pending *orchestrator.ProfileEditPendingError
			if errors.As(err, &pending) {
				return http.StatusAccepted, newProfileApprovalResponse(&pending.Request), nil
			}
			return 0, nil, err
		}
		created := toProfileResponse(rec)
		created.Warnings = profileLifetimeWarnings(req.Spec)
		return http.StatusCreated, created, nil
	})
}

// Authoring or restoring an enrollment profile must resolve its selected
// issuer in this tenant before that revision can be activated.
func (a *API) checkProfileUpstream(ctx context.Context, tenantID string, spec json.RawMessage) error {
	var p profile.CertificateProfile
	if err := json.Unmarshal(spec, &p); err != nil {
		return errStatus(http.StatusBadRequest, "invalid certificate profile")
	}
	if err := a.checkProfileDefaultOwner(ctx, tenantID, p.DefaultOwnerID); err != nil {
		return err
	}
	if p.ManagedCAID != "" {
		principal, ok := ctx.Value(principalCtxKey).(authz.Principal)
		if !ok || !principal.Can(authz.IssuersWrite, authz.Scope{TenantID: tenantID, Issuer: p.ManagedCAID}) {
			return errStatus(http.StatusForbidden, "selecting a managed authority requires issuers:write on that authority")
		}
		if a.caHierarchy != nil && a.store != nil {
			ca, err := a.store.GetCAAuthority(ctx, tenantID, p.ManagedCAID)
			if err != nil && !store.IsNotFound(err) {
				return err
			}
			if err == nil && ca.Status == "active" && ca.SignerHandle != "" && ca.NotAfter != nil && time.Now().Before(*ca.NotAfter) {
				return nil
			}
		}
		return errStatus(http.StatusUnprocessableEntity, "managed_ca_id must identify an active, unexpired, signer-backed authority in this tenant")
	}
	if strings.TrimSpace(p.UpstreamExternalCA) == "" {
		return nil
	}
	if a.externalCAs == nil {
		return errStatus(http.StatusUnprocessableEntity, "upstream_external_ca names an external CA, but this deployment configures none")
	}
	items, err := a.externalCAs.ListExternalCAs(ctx, tenantID)
	if err != nil {
		return err
	}
	for _, item := range items {
		if item.ID == p.UpstreamExternalCA {
			return nil
		}
	}
	return errStatus(http.StatusUnprocessableEntity, "upstream_external_ca "+p.UpstreamExternalCA+" is not an external CA configured for this tenant")
}

// checkProfileDefaultOwner refuses a default owner that is not a team of this tenant.
func (a *API) checkProfileDefaultOwner(ctx context.Context, tenantID, ownerID string) error {
	if ownerID == "" {
		return nil
	}
	owner, err := a.store.GetOwner(ctx, tenantID, ownerID)
	if store.IsNotFound(err) || (err == nil && owner.Kind != store.OwnerTeam) {
		return errStatus(http.StatusUnprocessableEntity, "default_owner_id must name a team that exists in this tenant. Create the team under Owners first.")
	}
	return err
}

func (a *API) listProfiles(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	recs, err := a.store.ListProfiles(r.Context(), tenantID)
	if err != nil {
		a.writeError(w, err)
		return
	}
	items := make([]profileResponse, 0, len(recs))
	for _, rec := range recs {
		items = append(items, toProfileResponse(rec))
	}
	uses, err := a.profileUsage(r.Context(), tenantID)
	if err != nil {
		a.writeError(w, err)
		return
	}
	counts, err := a.addIdentityUses(r.Context(), tenantID, uses)
	if err != nil {
		a.writeError(w, err)
		return
	}
	issuers, err := a.profileIssuerNames(r.Context(), tenantID)
	if err != nil {
		a.writeError(w, err)
		return
	}
	withProfileUsage(items, recs, uses, counts, issuers)
	if err := a.withOpenWays(r.Context(), tenantID, items); err != nil {
		a.writeError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (a *API) getProfileVersion(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	version, err := strconv.Atoi(r.PathValue("version"))
	if err != nil || version < 1 {
		a.writeError(w, errStatus(http.StatusBadRequest, "version must be a positive integer"))
		return
	}
	rec, err := a.store.GetProfileVersion(r.Context(), tenantID, r.PathValue("name"), version)
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, toProfileResponse(rec))
}

func decodeProfileRestoreRequest(r *http.Request) (profileRestoreRequest, error) {
	var req profileRestoreRequest
	if err := decodeJSON(r, &req); err != nil {
		return profileRestoreRequest{}, errWithStatus(http.StatusBadRequest, err)
	}
	if req.ExpectedActiveVersion < 1 {
		return profileRestoreRequest{}, errStatus(http.StatusBadRequest, "expected_active_version must be a positive integer")
	}
	req.Reason = strings.TrimSpace(req.Reason)
	if len(req.Reason) == 0 {
		return profileRestoreRequest{}, errStatus(http.StatusBadRequest, "reason is required")
	}
	if len(req.Reason) > 1000 {
		return profileRestoreRequest{}, errStatus(http.StatusBadRequest, "reason must be 1000 characters or fewer")
	}
	return req, nil
}

func profileVersionFromPath(r *http.Request) (int, error) {
	version, err := strconv.Atoi(r.PathValue("version"))
	if err != nil || version < 1 {
		return 0, errStatus(http.StatusBadRequest, "version must be a positive integer")
	}
	return version, nil
}

func profileRestoreAPIError(err error) error {
	switch {
	case errors.Is(err, orchestrator.ErrProfileRestoreStale):
		return errStatus(http.StatusConflict, "The active rule changed after this recovery was reviewed. Preview it again before restoring.")
	case errors.Is(err, orchestrator.ErrProfileRestoreAlreadyActive):
		return errStatus(http.StatusConflict, "The selected rule version is already active; no recovery change is needed.")
	default:
		return err
	}
}

// previewProfileRestore is intentionally a POST-shaped read because the exact
// proposal is in the request body. It emits no event and contacts no external
// system; the mutation rechecks the active-version fence at confirmation time.
func (a *API) previewProfileRestore(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	version, err := profileVersionFromPath(r)
	if err != nil {
		a.writeError(w, err)
		return
	}
	req, err := decodeProfileRestoreRequest(r)
	if err != nil {
		a.writeError(w, err)
		return
	}
	plan, err := a.orch.PlanProfileRestore(r.Context(), tenantID, r.PathValue("name"), version, req.ExpectedActiveVersion, req.Reason)
	if err != nil {
		a.writeError(w, profileRestoreAPIError(err))
		return
	}
	a.writeJSON(w, http.StatusOK, plan)
}

//trstctl:mutation
func (a *API) restoreProfileVersion(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		version, err := profileVersionFromPath(r)
		if err != nil {
			return 0, nil, err
		}
		req, err := decodeProfileRestoreRequest(r)
		if err != nil {
			return 0, nil, err
		}
		// Restoring a prior version can switch the signing authority just like
		// creating a profile. Check the immutable version before activation.
		previous, err := a.store.GetProfileVersion(ctx, tenantID, r.PathValue("name"), version)
		if err != nil {
			return 0, nil, err
		}
		if err := a.checkProfileUpstream(ctx, tenantID, previous.Spec); err != nil {
			return 0, nil, err
		}
		rec, err := a.orch.RestoreProfileVersion(ctx, tenantID, r.PathValue("name"), version, req.ExpectedActiveVersion, req.Reason)
		if err != nil {
			var pending *orchestrator.ProfileEditPendingError
			if errors.As(err, &pending) {
				return http.StatusAccepted, newProfileApprovalResponse(&pending.Request), nil
			}
			return 0, nil, profileRestoreAPIError(err)
		}
		return http.StatusCreated, toProfileResponse(rec), nil
	})
}
