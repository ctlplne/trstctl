// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"net/http"

	"trstctl.com/trstctl/internal/store"
)

// maxEndpointBindingBatch bounds the sites that one batch preview reviews.
const maxEndpointBindingBatch = 100

type endpointBindingBatchRequest struct {
	Sites []json.RawMessage `json:"sites"`
}

// endpointBindingBatchSite is the review of one site of a batch: what it has now, what it gets,
// which agent takes it and where, or why it cannot be moved.
type endpointBindingBatchSite struct {
	Index        int    `json:"index"`
	IdentityName string `json:"identity_name,omitempty"`
	Movable      bool   `json:"movable"`
	Reason       string `json:"reason,omitempty"`
	AgentID      string `json:"agent_id,omitempty"`
	AgentName    string `json:"agent_name,omitempty"`
	CertPath     string `json:"cert_path,omitempty"`
	KeyPath      string `json:"key_path,omitempty"`
	CurrentKey   string `json:"current_key,omitempty"`
	NewKey       string `json:"new_key,omitempty"`
	// KeyTypeChanges is true when the new key is of another type than the key the site has now.
	KeyTypeChanges bool                            `json:"key_type_changes,omitempty"`
	Preview        *endpointBindingPreviewResponse `json:"preview,omitempty"`
}

type endpointBindingBatchPreview struct {
	Items   []endpointBindingBatchSite `json:"items"`
	Movable int                        `json:"movable"`
	Blocked int                        `json:"blocked"`
}

// previewEndpointBindingBatch reviews every site of a batch with the ordinary preview of its own
// binding, so each answer is the one that creating that binding would be held to. It changes
// nothing, and a site that cannot be moved says why without stopping the others. Creating the
// bindings stays one create for each site, with its own preview fingerprint, checks and approvals.
func (a *API) previewEndpointBindingBatch(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	if err := requireEndpointIssuancePermission(r.Context(), tenantID); err != nil {
		a.writeError(w, err)
		return
	}
	var req endpointBindingBatchRequest
	if err := decodeJSON(r, &req); err != nil {
		a.writeError(w, errWithStatus(http.StatusBadRequest, err))
		return
	}
	if len(req.Sites) == 0 || len(req.Sites) > maxEndpointBindingBatch {
		a.writeError(w, errStatus(http.StatusBadRequest, "sites must hold between 1 and 100 endpoint binding requests"))
		return
	}
	out := endpointBindingBatchPreview{Items: make([]endpointBindingBatchSite, 0, len(req.Sites))}
	for i, raw := range req.Sites {
		site, err := a.previewBatchSite(r, tenantID, i, raw)
		if err != nil {
			a.writeError(w, err)
			return
		}
		if site.Movable {
			out.Movable++
		} else {
			out.Blocked++
		}
		out.Items = append(out.Items, site)
	}
	a.writeJSON(w, http.StatusOK, out)
}

// previewBatchSite returns an error only for a failure of the service, which stops the batch.
// A refusal of the site itself is its answer.
func (a *API) previewBatchSite(r *http.Request, tenantID string, index int, raw json.RawMessage) (endpointBindingBatchSite, error) {
	site := endpointBindingBatchSite{Index: index}
	refused := func(err error) (endpointBindingBatchSite, error) {
		if store.IsBusy(err) || store.IsUnavailable(err) || r.Context().Err() != nil {
			return site, err
		}
		site.Reason = err.Error()
		return site, nil
	}
	req, err := parseEndpointBindingRequest(raw)
	if err != nil {
		return refused(err)
	}
	site.IdentityName = req.IdentityName
	if req.Target != nil {
		if err := a.requireSecretReferencesReadIn(r.Context(), tenantID, "target.config", req.Target.Config); err != nil {
			return refused(err)
		}
	}
	preview, err := a.endpointBindingPreview(r.Context(), tenantID, req)
	if err != nil {
		return refused(err)
	}
	site.Movable, site.Preview = true, &preview
	if preview.DestinationCertificate.unanswered() != nil {
		site.Movable, site.Reason = false, preview.DestinationCertificate.Question
	}
	site.CurrentKey, site.NewKey = preview.CurrentKey, preview.NewKey
	var cfg struct {
		AgentID  string `json:"required_agent_id"`
		CertPath string `json:"cert_path"`
		KeyPath  string `json:"key_path"`
	}
	if json.Unmarshal(preview.Target.Config, &cfg) == nil {
		site.AgentID, site.CertPath, site.KeyPath = cfg.AgentID, cfg.CertPath, cfg.KeyPath
	}
	if agent, err := a.store.GetAgent(r.Context(), tenantID, site.AgentID); err == nil {
		site.AgentName = agent.Name
	}
	site.KeyTypeChanges = site.CurrentKey != "" && endpointKeyTypeChanges(site.CurrentKey, site.NewKey)
	return site, nil
}
