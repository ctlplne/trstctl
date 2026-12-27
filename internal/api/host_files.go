// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"errors"
	"net/http"
	"time"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// hostFileChange is one installed file that differs from what its agent left there.
type hostFileChange struct {
	ID            string    `json:"id"`
	AgentID       string    `json:"agent_id"`
	Host          string    `json:"host"`
	TargetID      string    `json:"target_id"`
	Target        string    `json:"target,omitempty"`
	Connector     string    `json:"connector"`
	Path          string    `json:"path"`
	Fingerprint   string    `json:"fingerprint"`
	CertificateID string    `json:"certificate_id,omitempty"`
	KeyFile       bool      `json:"key_file"`
	Differences   []string  `json:"differences"`
	Difference    string    `json:"difference"`
	Consequence   string    `json:"consequence"`
	PutBack       string    `json:"put_back"`
	DetectedAt    time.Time `json:"detected_at"`
	Status        string    `json:"status"`
}

type hostFileChangeList struct {
	Items []hostFileChange `json:"items"`
}

// How a change is put back: the delivery the host still holds, or a new key and
// certificate where it holds it no more.
const (
	hostFileSameCertificate = "same_certificate"
	hostFileNewKey          = "new_key"
)

func (a *API) hostFileRoutes() []route {
	idPath := []param{pathUUID("id")}
	return []route{
		{method: "GET", path: "/api/v1/hosts/file-changes", opID: "listHostFileChanges", summary: "List certificate and key files that an agent installed and that are no longer as it left them", handler: a.listHostFileChanges, query: []param{
			{name: "certificate_id", typ: "string", desc: "only the files of this certificate"},
			{name: "target_id", typ: "string", desc: "only the files of this destination"},
			{name: "agent_id", typ: "string", desc: "only the files on this agent's host"},
		}, resSchema: "HostFileChangeList", successCode: "200", perm: authz.ConnectorsRead},
		{method: "POST", path: "/api/v1/hosts/file-changes/{id}/put-back", opID: "putBackHostFile", summary: "Put a changed destination's files back: the same certificate where the host still holds its key, a new key and certificate where it does not", handler: a.putBackHostFile, pathParams: idPath, resSchema: "HostFileChange", successCode: "202", mutation: true, perm: authz.ConnectorsWrite},
		{method: "POST", path: "/api/v1/hosts/file-changes/{id}/release", opID: "releaseHostFile", summary: "Hand a changed file over to something else: the agent stops watching it until trstctl delivers to it again", handler: a.releaseHostFile, pathParams: idPath, resSchema: "HostFileChange", successCode: "200", mutation: true, perm: authz.ConnectorsWrite},
	}
}

func hostFileSchemas() map[string]*Schema {
	str := func() *Schema { return &Schema{Type: "string"} }
	change := &Schema{Type: "object", Properties: map[string]*Schema{
		"id": str(), "agent_id": str(), "host": str(), "target_id": str(), "target": str(), "connector": str(), "path": str(),
		"fingerprint": str(), "certificate_id": str(), "key_file": {Type: "boolean", Description: "Whether the file is the key file of the pair. No key material leaves the host."},
		"differences": {Type: "array", Items: &Schema{Type: "string", Enum: []string{"missing", "content", "mode", "owner", "not_a_file", "unreadable"}}},
		"difference":  str(), "consequence": str(),
		"put_back":    {Type: "string", Enum: []string{hostFileSameCertificate, hostFileNewKey}},
		"detected_at": {Type: "string", Format: "date-time"},
		"status":      {Type: "string", Enum: []string{"open", "resolved", "handed_over"}},
	}, Required: []string{"id", "agent_id", "host", "target_id", "connector", "path", "fingerprint", "key_file", "differences", "difference", "consequence", "put_back", "detected_at", "status"}}
	return map[string]*Schema{
		"HostFileChange":     change,
		"HostFileChangeList": {Type: "object", Properties: map[string]*Schema{"items": {Type: "array", Items: change}}, Required: []string{"items"}},
	}
}

func (a *API) hostFileResponse(ctx context.Context, tenantID string, c store.HostFileChange) (hostFileChange, error) {
	out := hostFileChange{ID: c.ID, AgentID: c.AgentID, Host: c.AgentName, TargetID: c.TargetID, Target: c.TargetName,
		Connector: c.Connector, Path: c.Path, Fingerprint: c.Fingerprint, KeyFile: c.PrivateKey, Differences: c.Differences,
		Difference:  projections.HostFileDifference(c.Differences, c.Mode, c.WantMode),
		Consequence: projections.HostFileConsequence(c.Differences, c.PrivateKey),
		PutBack:     hostFileNewKey, DetectedAt: c.DetectedAt, Status: "open"}
	if c.CanRestore {
		out.PutBack = hostFileSameCertificate
	}
	switch {
	case c.ReleasedAt != nil:
		out.Status = "handed_over"
	case c.ResolvedAt != nil:
		out.Status = "resolved"
	}
	cert, err := a.store.GetCertificateByFingerprint(ctx, tenantID, c.Fingerprint)
	if err == nil {
		out.CertificateID = cert.ID
	} else if !store.IsNotFound(err) {
		return out, err
	}
	return out, nil
}

func (a *API) listHostFileChanges(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	filter := store.HostFileChangeFilter{TargetID: r.URL.Query().Get("target_id"), AgentID: r.URL.Query().Get("agent_id")}
	if id := r.URL.Query().Get("certificate_id"); id != "" {
		if !validUUIDText(id) {
			a.writeError(w, errStatus(http.StatusBadRequest, "certificate_id must be one certificate's UUID"))
			return
		}
		cert, err := a.store.GetCertificate(r.Context(), tenantID, id)
		if err != nil {
			a.writeError(w, err)
			return
		}
		filter.Fingerprint = cert.Fingerprint
	}
	changes, err := a.store.ListHostFileChanges(r.Context(), tenantID, filter)
	if err != nil {
		a.writeError(w, err)
		return
	}
	out := hostFileChangeList{Items: []hostFileChange{}}
	for _, c := range changes {
		item, err := a.hostFileResponse(r.Context(), tenantID, c)
		if err != nil {
			a.writeError(w, err)
			return
		}
		out.Items = append(out.Items, item)
	}
	a.writeJSON(w, http.StatusOK, out)
}

func (a *API) openHostFileChange(ctx context.Context, tenantID, id string) (store.HostFileChange, error) {
	changes, err := a.store.ListHostFileChanges(ctx, tenantID, store.HostFileChangeFilter{ID: id})
	if err != nil {
		return store.HostFileChange{}, err
	}
	if len(changes) == 0 {
		return store.HostFileChange{}, errStatus(http.StatusNotFound, "no such changed file")
	}
	if changes[0].ResolvedAt != nil || changes[0].ReleasedAt != nil {
		return store.HostFileChange{}, errStatus(http.StatusConflict, "this change is closed already")
	}
	return changes[0], nil
}

func (a *API) releaseHostFile(w http.ResponseWriter, r *http.Request) {
	key, id := r.Header.Get("Idempotency-Key"), r.PathValue("id")
	a.mutate(w, r, key, func(ctx context.Context, tenantID string) (int, any, error) {
		change, err := a.openHostFileChange(ctx, tenantID, id)
		if err != nil {
			return 0, nil, err
		}
		if a.orch == nil {
			return 0, nil, errors.New("orchestrator is not configured")
		}
		if err := a.orch.ReleaseHostFile(ctx, tenantID, change.ID); err != nil {
			return 0, nil, err
		}
		now := time.Now().UTC()
		change.ReleasedAt = &now
		out, err := a.hostFileResponse(ctx, tenantID, change)
		return http.StatusOK, out, err
	})
}

func (a *API) putBackHostFile(w http.ResponseWriter, r *http.Request) {
	key, id := r.Header.Get("Idempotency-Key"), r.PathValue("id")
	principal, _ := r.Context().Value(principalCtxKey).(authz.Principal)
	a.mutate(w, r, key, func(ctx context.Context, tenantID string) (int, any, error) {
		change, err := a.openHostFileChange(ctx, tenantID, id)
		if err != nil {
			return 0, nil, err
		}
		if a.orch == nil {
			return 0, nil, errors.New("orchestrator is not configured")
		}
		target, identityID, err := a.hostFileDestination(ctx, tenantID, change)
		if err != nil {
			return 0, nil, err
		}
		if change.CanRestore {
			err = a.restoreHostFiles(ctx, tenantID, target, change.Fingerprint, identityID)
		} else {
			err = a.renewForHostFiles(ctx, tenantID, principal, identityID, key)
		}
		if err != nil {
			return 0, nil, err
		}
		out, err := a.hostFileResponse(ctx, tenantID, change)
		return http.StatusAccepted, out, err
	})
}

// hostFileDestination compares a change with its destination and delivery again,
// at the moment of the act: who does the work and with which settings comes from
// them, never from what a host reported.
func (a *API) hostFileDestination(ctx context.Context, tenantID string, change store.HostFileChange) (store.DeploymentTarget, string, error) {
	target, err := a.store.GetDeploymentTarget(ctx, tenantID, change.TargetID)
	if err != nil {
		return target, "", err
	}
	identityID, delivered, err := a.store.DeliveredThere(ctx, tenantID, target.ID, change.Fingerprint)
	if err != nil {
		return target, "", err
	}
	if agentID, err := connector.TargetHostAgentID(target.Config); err != nil || agentID != change.AgentID || !delivered {
		return target, "", errStatus(http.StatusConflict, "this destination is no longer served by this host with this certificate. Open the destination and deploy to it, or hand the file over.")
	}
	return target, identityID, nil
}

// restoreHostFiles queues the same delivery again for the agent that holds it.
func (a *API) restoreHostFiles(ctx context.Context, tenantID string, target store.DeploymentTarget, fingerprint, identityID string) error {
	if err := requireDeploymentTargetEnabled(target); err != nil {
		return err
	}
	if err := a.requireAgentJobKind("connector.rollback", "putting files back on this host"); err != nil {
		return err
	}
	route := orchestrator.DeploymentRoute(target)
	if route == "" {
		route = target.Name
	}
	agentID, err := connector.TargetHostAgentID(target.Config)
	if err != nil {
		return err
	}
	queued, err := a.orch.RequestConnectorRollback(ctx, tenantID, orchestrator.ConnectorRollbackRequest{
		Connector: target.Type, Target: route, TargetID: target.ID, IdentityID: identityID, TargetConfig: target.Config,
		PredecessorFingerprint: fingerprint, RequiredAgentID: agentID, Reason: "put changed files back",
	})
	if errors.Is(err, store.ErrUnsafeRollback) {
		return errStatus(http.StatusConflict, "this certificate may not be installed again: it is revoked, retired or no longer recorded. Renew the identity to get a new key and certificate.")
	}
	if err != nil {
		return err
	}
	if !queued.Queued {
		return errStatus(http.StatusConflict, "the files could not be queued again; see the delivery receipts of this destination")
	}
	return nil
}

// renewForHostFiles asks for a new key and certificate where the host holds the old ones no more.
func (a *API) renewForHostFiles(ctx context.Context, tenantID string, principal authz.Principal, identityID, key string) error {
	if identityID == "" {
		return errStatus(http.StatusConflict, "this host no longer holds the key, and no delivery receipt names the identity. Renew the identity of this destination.")
	}
	if !applicationSectionAllowed(ctx, tenantID, authz.IdentitiesWrite) {
		return errStatus(http.StatusForbidden, "this host no longer holds the key: issuing a new one requires "+string(authz.IdentitiesWrite))
	}
	status, _, err := a.executeIdentityTransition(ctx, tenantID, principal, identityID,
		transitionRequest{To: string(orchestrator.StateRenewing), Reason: "installed files changed on the host"}, key)
	if err != nil {
		return err
	}
	if status >= http.StatusBadRequest {
		return errStatus(status, "the identity could not be renewed; open it to see why")
	}
	return nil
}
