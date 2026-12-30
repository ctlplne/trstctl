// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// maxClosedSites bounds one close command, so a single request stays a bounded piece of work.
const maxClosedSites = 200

type identityCloseRequest struct {
	IdentityIDs []string `json:"identity_ids"`
	Preview     bool     `json:"preview,omitempty"`
}

// Results of closing one site.
const (
	siteClosed        = "closed"
	siteWouldClose    = "would_close"
	siteAlreadyClosed = "already_closed"
	siteCannotClose   = "cannot_close"
	siteCloseFailed   = "failed"
)

type identityCloseItem struct {
	IdentityID string `json:"identity_id"`
	Name       string `json:"name"`
	State      string `json:"state"`
	Result     string `json:"result"`
	// Steps say what the command does, and Yours what stays for the operator to do.
	Steps  []string `json:"steps"`
	Yours  []string `json:"yours"`
	Detail string   `json:"detail,omitempty"`
}

// unfinished holds for a site that failed or whose destination stays, so that repeating the
// command has something to do.
func (i identityCloseItem) unfinished() bool {
	return i.Result == siteCloseFailed || i.Result == siteClosed && i.Detail != ""
}

type identityCloseResponse struct {
	Preview bool `json:"preview"`
	// ApprovalRequired says that another person approves the revocation before anything happens.
	ApprovalRequired bool                `json:"approval_required"`
	Items            []identityCloseItem `json:"items"`
}

// closingSite is one identity to take out of service, with the destination that nothing else uses.
type closingSite struct {
	identity    store.Identity
	destination *store.SiteDestination
	item        identityCloseItem
}

func (s closingSite) state() orchestrator.State { return orchestrator.State(s.identity.Status) }

// closeIdentities takes sites out of service: it ends renewal, revokes the certificate with
// cessationOfOperation, retires the identity, and removes its destination when nothing else
// uses it. The revocation is that of a named set of identities, with the same checks and one
// approval for all of them, and nothing changes before it is given. The command can be repeated:
// a site that is closed is reported as such, and one that stopped halfway continues.
//
//trstctl:mutation
func (a *API) closeIdentities(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		if a.orch == nil {
			return 0, nil, errStatus(http.StatusServiceUnavailable, "closing sites is not configured")
		}
		var req identityCloseRequest
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		ids, ok := selectedUUIDs(req.IdentityIDs, maxClosedSites)
		if !ok {
			return 0, nil, errStatus(http.StatusBadRequest, "name between 1 and 200 identities to close, each by its ID")
		}
		principal, _ := r.Context().Value(principalCtxKey).(authz.Principal)
		sites, err := a.sitesToClose(ctx, tenantID, ids)
		if err != nil {
			return 0, nil, err
		}
		resp := identityCloseResponse{Preview: req.Preview, Items: make([]identityCloseItem, 0, len(sites))}
		revoke := false
		var named []string // every site that can close: a repeat after a stop names the same set
		for _, site := range sites {
			if site.item.Result != siteCannotClose && site.state() != orchestrator.StateRequested {
				named = append(named, site.identity.ID)
			}
			if !orchestrator.CanTransition(site.state(), orchestrator.StateRevoked) {
				continue
			}
			revoke = true
			gate, err := a.revocationGate(ctx, tenantID, site.identity)
			if err != nil {
				return 0, nil, err
			}
			resp.ApprovalRequired = resp.ApprovalRequired || gate.RequireApproval
		}
		if !req.Preview {
			if err := a.closeSites(ctx, tenantID, idempotencyKey, principal, named, sites, revoke); err != nil {
				return 0, nil, err
			}
		}
		for _, site := range sites {
			resp.Items = append(resp.Items, site.item)
		}
		return closeOutcome(resp)
	})
}

// closeOutcome answers a close command. An answer that tells the operator to repeat the command
// is not kept under the Idempotency-Key, so that the repeat tries the failed sites again and
// leaves the closed ones alone.
func closeOutcome(resp identityCloseResponse) (int, any, error) {
	if slices.ContainsFunc(resp.Items, identityCloseItem.unfinished) {
		return 0, nil, &waitingAnswer{status: http.StatusOK, body: resp}
	}
	return http.StatusOK, resp, nil
}

// sitesToClose reads the named identities and says for each what closing it would do.
func (a *API) sitesToClose(ctx context.Context, tenantID string, ids []string) ([]*closingSite, error) {
	found, err := a.store.ListIdentitiesByIDs(ctx, tenantID, ids)
	if err != nil {
		return nil, err
	}
	byID := make(map[string]store.Identity, len(found))
	for _, identity := range found {
		byID[identity.ID] = identity
	}
	destinations, err := a.store.DestinationsUsedOnlyBy(ctx, tenantID, ids)
	if err != nil {
		return nil, err
	}
	mayRemove := applicationSectionAllowed(ctx, tenantID, authz.ConnectorsWrite)
	sites := make([]*closingSite, 0, len(ids))
	for _, id := range ids {
		identity, ok := byID[id]
		if !ok {
			return nil, errStatus(http.StatusNotFound, "identity "+id+" was not found")
		}
		if identity.Kind != store.KindX509Certificate {
			return nil, errStatus(http.StatusBadRequest, identity.Name+" is no certificate of a site, so there is no site to close")
		}
		site := &closingSite{identity: identity, item: identityCloseItem{IdentityID: identity.ID, Name: identity.Name, State: identity.Status,
			Result: siteWouldClose, Steps: []string{}, Yours: []string{}}}
		destination, unused := destinations[id]
		switch state := site.state(); {
		case state == orchestrator.StateRetired:
			// A previous close may have retired the site while a host
			// cleanup still needed this exact destination revision.
			if !unused || !mayRemove || destination.RetiredBy != destination.RemovalKey(tenantID) {
				site.item.Result, site.item.Detail = siteAlreadyClosed, "This site is closed already."
			}
		case state == orchestrator.StateRequested:
			site.item.Steps = append(site.item.Steps, "The identity is closed. No certificate was ever issued for it, so nothing is revoked.")
		case state != orchestrator.StateRevoked && !orchestrator.CanTransition(state, orchestrator.StateRevoked):
			site.item.Result, site.item.Detail = siteCannotClose, "This identity cannot be closed in its current state."
		default:
			site.item.Steps = append(site.item.Steps, "Renewal stops.")
			if state == orchestrator.StateRevoked {
				site.item.Steps = append(site.item.Steps, "The certificate is revoked already.")
			} else {
				site.item.Steps = append(site.item.Steps, "The certificate is revoked with the reason cessationOfOperation.")
			}
			site.item.Steps = append(site.item.Steps, "The identity is retired. Its endpoint check and the warnings about the site end; its history stays.")
			site.item.Yours = append(site.item.Yours, "Remove the site from the configuration of its web server.",
				"Delete the certificate and key files of the site on the host.")
		}
		if site.item.Result == siteWouldClose && unused {
			if mayRemove {
				site.destination = &destination
				site.item.Steps = append(site.item.Steps, "The destination "+destination.Name+" is removed, because nothing else uses it.")
			} else {
				site.item.Yours = append(site.item.Yours, "Ask somebody who may change destinations to remove the one of this site: nothing else uses it.")
			}
		}
		sites = append(sites, site)
	}
	return sites, nil
}

// closeSites revokes the named identities as one set, retires each and removes the destinations
// that nothing else uses. It returns an error only while nothing has changed; what happens to a
// site afterwards is in its item.
func (a *API) closeSites(ctx context.Context, tenantID, commandKey string, principal authz.Principal, ids []string, sites []*closingSite, revoke bool) error {
	failed := map[string]string{}
	if revoke {
		// The whole set is named also when a part of it is revoked already: a command that
		// stopped halfway continues under the approval of the set that it started with.
		result, err := a.revokeNamedIdentities(ctx, tenantID, commandKey, principal, orchestrator.BulkRevokeRequest{
			IDs: ids, Reason: string(crypto.RevocationReasonCessationOfOperation)})
		if err != nil {
			return err
		}
		for _, item := range result.Items {
			if item.Status == "failed" {
				failed[item.ID] = item.Error
			}
		}
	}
	for _, site := range sites {
		if site.item.Result != siteWouldClose {
			continue
		}
		if detail := failed[site.identity.ID]; detail != "" {
			site.item.Result, site.item.Detail = siteCloseFailed, "The certificate could not be revoked: "+detail
			continue
		}
		if site.state() != orchestrator.StateRetired {
			var key string
			if site.destination != nil {
				key = site.destination.RemovalKey(tenantID)
			}
			if err := a.orch.TransitionWithIdempotency(ctx, tenantID, site.identity.ID, orchestrator.StateRetired, "Site taken out of service", key); err != nil {
				if site.state() != orchestrator.StateRequested {
					site.item.State = string(orchestrator.StateRevoked)
				}
				site.item.Result, site.item.Detail = siteCloseFailed, "The identity could not be retired: "+closeFailure(err)+" Repeat the command."
				continue
			}
		}
		site.item.State, site.item.Result = string(orchestrator.StateRetired), siteClosed
	}
	// Finish all retirements before removing a shared destination. A
	// failed retirement must keep the destination available to its users.
	for _, site := range sites {
		if site.item.Result != siteClosed || site.destination == nil {
			continue
		}
		err := a.orch.RemoveClosedSiteDestination(ctx, tenantID, *site.destination)
		switch {
		case errors.Is(err, store.ErrSiteDestinationChanged):
			site.item.Detail = "The destination changed or is still in use. Review its current sites before trying again."
		case err != nil && !store.IsNotFound(err):
			site.item.Detail = "The destination " + site.destination.Name + " could not be removed yet: " + closeFailure(err) + " Repeat the command, or remove the destination."
		}
	}
	return nil
}

// closeFailure is a refusal of the lifecycle in its own words, and nothing of any other error.
func closeFailure(err error) string {
	for _, known := range []error{orchestrator.ErrTargetCallInProgress, orchestrator.ErrTargetCleanupPending, orchestrator.ErrInvalidTransition} {
		if errors.Is(err, known) {
			return strings.TrimSuffix(strings.TrimPrefix(known.Error(), "orchestrator: "), ".") + "."
		}
	}
	return "an internal error; the server's log has it."
}
