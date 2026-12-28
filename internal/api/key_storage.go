// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"net/http"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

const maxSoftwareKeyReason = 1024

type targetKeyStorageResponse struct {
	// Storage is empty until the device has been asked.
	Storage string     `json:"storage,omitempty"`
	Said    string     `json:"said,omitempty"`
	Why     string     `json:"why,omitempty"`
	Device  string     `json:"device,omitempty"`
	Binding string     `json:"binding,omitempty"`
	Object  string     `json:"object,omitempty"`
	ReadAt  *time.Time `json:"read_at,omitempty"`
	// Stops says why a software key is not delivered here.
	Stops      string                         `json:"stops,omitempty"`
	Permission *softwareKeyPermissionResponse `json:"software_key_permission,omitempty"`
}

type softwareKeyPermissionResponse struct {
	AllowedBy  string    `json:"allowed_by"`
	ApprovedBy []string  `json:"approved_by,omitempty"`
	Reason     string    `json:"reason"`
	AllowedAt  time.Time `json:"allowed_at"`
}

type softwareKeyPermissionRequest struct {
	Reason string `json:"reason"`
}

func (a *API) keyStorageRoutes(idPath []param) []route {
	const path = "/api/v1/connectors/targets/{id}/software-key-permission"
	return []route{
		{method: "POST", path: path, opID: "allowSoftwareKey", summary: "Allow a software key for one destination whose device does not tell where the key in use lives (administrator only)",
			handler: a.allowSoftwareKey, pathParams: idPath, reqSchema: "SoftwareKeyPermissionRequest", resSchema: "DeploymentTarget", successCode: "200", mutation: true, perm: authz.Wildcard},
		{method: "DELETE", path: path, opID: "withdrawSoftwareKey", summary: "Withdraw the permission to use a software key for one destination",
			handler: a.withdrawSoftwareKey, pathParams: idPath, resSchema: "DeploymentTarget", successCode: "200", mutation: true, perm: authz.Wildcard},
	}
}

// targetKeyStorage is what a destination's page shows about the key in use.
func (a *API) targetKeyStorage(ctx context.Context, tenantID string, target store.DeploymentTarget) (*targetKeyStorageResponse, error) {
	if !connector.KeyStorageFamily(target.Type) {
		return nil, nil
	}
	known, err := a.store.TargetKeyStorage(ctx, tenantID, target.ID)
	if err != nil {
		return nil, err
	}
	out := &targetKeyStorageResponse{}
	if r := known.Reading; r != nil {
		readAt := known.ReadAt
		out.Storage, out.Said, out.Why, out.ReadAt = string(r.Storage), r.Said, r.Why, &readAt
		out.Device, out.Binding, out.Object = r.Device, r.Binding, r.Object
		if connector.CheckKeyStorage(*r, known.SoftwareKeyAllowed()) != nil {
			out.Stops = r.Words()
		}
	}
	if p := known.Permission; p != nil {
		out.Permission = &softwareKeyPermissionResponse{AllowedBy: p.AllowedBy, Reason: p.Reason, AllowedAt: p.AllowedAt}
		if p.ApprovedBy != "" {
			out.Permission.ApprovedBy = strings.Split(p.ApprovedBy, ", ")
		}
	}
	return out, nil
}

func (a *API) keyStorageTarget(ctx context.Context, tenantID, id string) (store.DeploymentTarget, error) {
	target, err := a.store.GetDeploymentTarget(ctx, tenantID, id)
	if err != nil {
		return target, err
	}
	if !connector.KeyStorageFamily(target.Type) {
		return target, errStatus(http.StatusUnprocessableEntity, "trstctl cannot read where a key is held on this kind of destination, so there is nothing to allow")
	}
	return target, nil
}

func (a *API) keyStorageTargetResponse(ctx context.Context, tenantID string, target store.DeploymentTarget) (deploymentTargetResponse, error) {
	response := toDeploymentTargetResponse(target)
	var err error
	response.KeyStorage, err = a.targetKeyStorage(ctx, tenantID, target)
	return response, err
}

// allowSoftwareKey records the permission. Where a second person decides
// changes of security, one decides this too.
//
//trstctl:mutation
func (a *API) allowSoftwareKey(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	id := r.PathValue("id")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		var req softwareKeyPermissionRequest
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		reason := strings.TrimSpace(req.Reason)
		if reason == "" || len(reason) > maxSoftwareKeyReason {
			return 0, nil, errStatus(http.StatusBadRequest, "say why in \"reason\" (at most 1024 characters)")
		}
		target, err := a.keyStorageTarget(ctx, tenantID, id)
		if err != nil {
			return 0, nil, err
		}
		known, err := a.store.TargetKeyStorage(ctx, tenantID, target.ID)
		if err != nil {
			return 0, nil, err
		}
		if known.Reading != nil && known.Reading.Storage == connector.KeyHardware {
			return 0, nil, errStatus(http.StatusConflict, "the key in use is in hardware, which no permission changes. "+known.Reading.Words())
		}
		actor, err := requestPrincipalSubject(ctx)
		if err != nil {
			return 0, nil, err
		}
		address := store.TargetKeyAddress(target)
		var since string
		if known.Permission != nil {
			since = known.Permission.AllowedAt.UTC().Format(time.RFC3339Nano)
		}
		const resource, action = "software_key_permission", "allow"
		object := connector.RouteFromConfig(target.Config)
		if object != "" {
			object = ", object " + object + ","
		}
		if err := a.decideGovernanceChange(ctx, tenantID, actor, "software-key\x00"+target.ID+"\x00"+idempotencyKey, governedChange{
			Change: "destination.software_key", ResourceKind: resource, Action: action, ResourceID: target.ID, Name: target.Name,
			From: "address:" + address + " since:" + since, Reason: reason,
			Statement: []string{"Allow a software key on the destination " + target.Name + object + " where the device does not tell where the key in use lives. A key that is known to be in hardware is still never replaced."},
		}); err != nil {
			return 0, nil, err
		}
		allowed := projections.SoftwareKeyAllowed{TargetID: target.ID, AddressSHA256: address, Reason: reason, AllowedBy: actor}
		if a.governsChanges() {
			request, err := a.store.LatestOperationApprovalForResource(ctx, tenantID, resource, target.ID, action)
			if err != nil {
				return 0, nil, err
			}
			approvers, err := a.store.OperationApprovalApprovers(ctx, tenantID, []string{request.ID})
			if err != nil {
				return 0, nil, err
			}
			allowed.ApprovedBy = approvers[request.ID]
		}
		if err := a.orch.AllowSoftwareKey(ctx, tenantID, idempotencyKey, allowed); err != nil {
			return 0, nil, err
		}
		response, err := a.keyStorageTargetResponse(ctx, tenantID, target)
		return http.StatusOK, response, err
	})
}

// withdrawSoftwareKey ends the permission. Taking it back needs no second
// person: it can only stop a delivery.
//
//trstctl:mutation
func (a *API) withdrawSoftwareKey(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	id := r.PathValue("id")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		target, err := a.keyStorageTarget(ctx, tenantID, id)
		if err != nil {
			return 0, nil, err
		}
		if err := a.orch.WithdrawSoftwareKey(ctx, tenantID, idempotencyKey, target.ID); err != nil {
			return 0, nil, err
		}
		response, err := a.keyStorageTargetResponse(ctx, tenantID, target)
		return http.StatusOK, response, err
	})
}
