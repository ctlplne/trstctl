// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// maxHandedOverTo bounds the recorded name of who takes a site.
const maxHandedOverTo = 200

type identityHandOverRequest struct {
	IdentityIDs []string `json:"identity_ids"`
	HandedTo    string   `json:"handed_to"`
	Preview     bool     `json:"preview,omitempty"`
}

// Results of handing over one site.
const (
	siteHandedOver        = "handed_over"
	siteWouldHandOver     = "would_hand_over"
	siteAlreadyHandedOver = "already_handed_over"
	siteCannotHandOver    = "cannot_hand_over"
	siteHandOverFailed    = "failed"
)

// handOverItem is what whoever takes a site needs to know about it.
type handOverItem struct {
	IdentityID   string               `json:"identity_id"`
	Name         string               `json:"name"`
	State        string               `json:"state"`
	Result       string               `json:"result,omitempty"`
	Detail       string               `json:"detail,omitempty"`
	HandedOverAt *time.Time           `json:"handed_over_at,omitempty"`
	HandedTo     string               `json:"handed_to,omitempty"`
	Certificate  *handOverCertificate `json:"certificate,omitempty"`
	Owner        *handOverOwner       `json:"owner,omitempty"`
	Destination  *handOverDestination `json:"destination,omitempty"`
}

type handOverCertificate struct {
	Serial      string     `json:"serial"`
	Fingerprint string     `json:"fingerprint"`
	Issuer      string     `json:"issuer"`
	DNSNames    []string   `json:"dns_names"`
	NotAfter    *time.Time `json:"not_after,omitempty"`
}

type handOverOwner struct {
	Name  string `json:"name"`
	Email string `json:"email,omitempty"`
}

type handOverDestination struct {
	Name      string `json:"name"`
	Connector string `json:"connector"`
	Agent     string `json:"agent,omitempty"`
	// Files maps each setting of the destination that names a file, a place or
	// the address checked to its value.
	Files map[string]string `json:"files"`
}

type identityHandOverResponse struct {
	Preview bool           `json:"preview"`
	Items   []handOverItem `json:"items"`
}

type handedOverListResponse struct {
	Items []handOverItem `json:"items"`
}

// handOverSettings are the destination settings that say where things are on the
// host. Settings that hold or point at a credential are never listed.
var handOverSettings = []string{"cert_path", "key_path", "chain_path", "fullchain_path", "ca_path", "keystore_path",
	"truststore_path", "profile", "site", "verify_address", "verify_server_name"}

// handOverIdentities ends trstctl's part in sites that somebody else takes:
// renewal and watching stop, and the certificate stays valid and in place.
//
//trstctl:mutation
func (a *API) handOverIdentities(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		if a.orch == nil {
			return 0, nil, errStatus(http.StatusServiceUnavailable, "handing sites over is not configured")
		}
		var req identityHandOverRequest
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		ids, ok := selectedUUIDs(req.IdentityIDs, maxClosedSites)
		if !ok {
			return 0, nil, errStatus(http.StatusBadRequest, "name between 1 and 200 identities to hand over, each by its ID")
		}
		to := strings.TrimSpace(req.HandedTo)
		if to == "" || utf8.RuneCountInString(to) > maxHandedOverTo || strings.IndexFunc(to, unicode.IsControl) >= 0 {
			return 0, nil, errStatus(http.StatusBadRequest, "say in handed_to who takes the sites, in at most 200 characters on one line")
		}
		items, err := a.handOverItems(ctx, tenantID, ids)
		if err != nil {
			return 0, nil, err
		}
		for i := range items {
			item := &items[i]
			switch state := orchestrator.State(item.State); {
			case state == orchestrator.StateHandedOver:
				item.Result, item.Detail = siteAlreadyHandedOver, "This site was handed over already."
				continue
			case state != orchestrator.StateIssued && state != orchestrator.StateDeployed &&
				state != orchestrator.StateRenewing && state != orchestrator.StateRenewalFailed:
				item.Result, item.Detail = siteCannotHandOver, "Only a site with a certificate in use can be handed over."
				continue
			}
			item.Result = siteWouldHandOver
			if req.Preview {
				continue
			}
			if err := a.orch.HandOver(ctx, tenantID, item.IdentityID, store.HandOverReasonPrefix+to); err != nil {
				item.Result, item.Detail = siteHandOverFailed, "The site could not be handed over: "+closeFailure(err)+" Repeat the command."
				continue
			}
			now := time.Now().UTC()
			item.Result, item.State, item.HandedOverAt, item.HandedTo = siteHandedOver, string(orchestrator.StateHandedOver), &now, to
		}
		resp := identityHandOverResponse{Preview: req.Preview, Items: items}
		if slices.ContainsFunc(items, func(i handOverItem) bool { return i.Result == siteHandOverFailed }) {
			return 0, nil, &waitingAnswer{status: http.StatusOK, body: resp}
		}
		return http.StatusOK, resp, nil
	})
}

// listHandedOver lists the handed-over sites with what whoever took them needs.
func (a *API) listHandedOver(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	records, err := a.store.HandedOverIdentities(r.Context(), tenantID, wholeListPage)
	if err != nil {
		a.writeError(w, err)
		return
	}
	ids := make([]string, 0, len(records))
	for _, record := range records {
		ids = append(ids, record.IdentityID)
	}
	items, err := a.handOverItems(r.Context(), tenantID, ids)
	if err != nil {
		a.writeError(w, err)
		return
	}
	for i := range items {
		at := records[i].At.UTC()
		items[i].HandedOverAt, items[i].HandedTo = &at, records[i].To
	}
	a.writeJSON(w, http.StatusOK, handedOverListResponse{Items: items})
}

// handOverItems reads each site, in the order named.
func (a *API) handOverItems(ctx context.Context, tenantID string, ids []string) ([]handOverItem, error) {
	items := make([]handOverItem, 0, len(ids))
	if len(ids) == 0 {
		return items, nil
	}
	found, err := a.store.ListIdentitiesByIDs(ctx, tenantID, ids)
	if err != nil {
		return nil, err
	}
	mayReadTargets := applicationSectionAllowed(ctx, tenantID, authz.ConnectorsRead)
	for _, id := range ids {
		index := slices.IndexFunc(found, func(identity store.Identity) bool { return identity.ID == id })
		if index < 0 {
			return nil, errStatus(http.StatusNotFound, "identity "+id+" was not found")
		}
		identity := found[index]
		if identity.Kind != store.KindX509Certificate {
			return nil, errStatus(http.StatusBadRequest, identity.Name+" is no certificate of a site, so there is no site to hand over")
		}
		item := handOverItem{IdentityID: identity.ID, Name: identity.Name, State: identity.Status}
		if item.Certificate, err = a.handOverCertificate(ctx, tenantID, identity); err != nil {
			return nil, err
		}
		if owner, err := a.store.GetOwner(ctx, tenantID, identity.OwnerID); err == nil {
			item.Owner = &handOverOwner{Name: owner.Name, Email: owner.Email}
		} else if !store.IsNotFound(err) {
			return nil, err
		}
		if mayReadTargets {
			if item.Destination, err = a.handOverDestination(ctx, tenantID, identity); err != nil {
				return nil, err
			}
		}
		items = append(items, item)
	}
	return items, nil
}

// handOverCertificate is the certificate the site serves: the last one delivered,
// or else the newest active one issued for it.
func (a *API) handOverCertificate(ctx context.Context, tenantID string, identity store.Identity) (*handOverCertificate, error) {
	var cert store.Certificate
	fingerprint, delivered, err := a.store.LatestDeployedCertificateFingerprintForIdentity(ctx, tenantID, identity.ID)
	if err != nil {
		return nil, err
	}
	if delivered {
		cert, err = a.store.GetCertificateByFingerprint(ctx, tenantID, fingerprint)
		if err != nil && !store.IsNotFound(err) {
			return nil, err
		}
	}
	if cert.ID == "" {
		active, err := a.store.ListActiveIssuedCertificatesForIdentity(ctx, tenantID, identity.OwnerID, identity.Name)
		if err != nil || len(active) == 0 {
			return nil, err
		}
		cert = active[len(active)-1]
	}
	return &handOverCertificate{Serial: cert.Serial, Fingerprint: cert.Fingerprint, Issuer: cert.Issuer,
		DNSNames: append([]string{}, cert.SANs...), NotAfter: cert.NotAfter}, nil
}

func (a *API) handOverDestination(ctx context.Context, tenantID string, identity store.Identity) (*handOverDestination, error) {
	targetID := targetIDFromIdentityAttrs(identity.Attributes)
	if targetID == "" {
		return nil, nil
	}
	target, err := a.store.GetDeploymentTarget(ctx, tenantID, targetID)
	if store.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	out := &handOverDestination{Name: target.Name, Connector: target.Type, Files: map[string]string{}}
	var config map[string]any
	if json.Unmarshal(target.Config, &config) == nil {
		for _, key := range handOverSettings {
			if value, ok := config[key].(string); ok && value != "" {
				out.Files[key] = value
			}
		}
	}
	if agentID, err := connector.TargetHostAgentID(target.Config); err == nil && agentID != "" {
		if agent, err := a.store.GetAgent(ctx, tenantID, agentID); err == nil {
			out.Agent = agent.Name
		} else if !store.IsNotFound(err) {
			return nil, err
		}
	}
	return out, nil
}
