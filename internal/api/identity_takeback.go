// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// takeBackReasonPrefix starts the reason recorded with a site that is taken back.
const takeBackReasonPrefix = "Taken back from: "

// Results of taking back one site.
const (
	siteTakenBack      = "taken_back"
	siteWouldTakeBack  = "would_take_back"
	siteNotHandedOver  = "not_handed_over"
	siteCannotTakeBack = "cannot_take_back"
	siteTakeBackFailed = "failed"
)

type identityTakeBackRequest struct {
	IdentityIDs []string `json:"identity_ids"`
	Preview     bool     `json:"preview,omitempty"`
}

type identityTakeBackResponse struct {
	Preview bool           `json:"preview"`
	Items   []handOverItem `json:"items"`
}

// takeBackIdentities is the way back from a hand-over while the certificate is
// valid: trstctl renews and watches the site again. It restarts issuance and
// delivery for the site, so it asks what a renewal asks, without a second person.
//
//trstctl:mutation
func (a *API) takeBackIdentities(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		if a.orch == nil {
			return 0, nil, errStatus(http.StatusServiceUnavailable, "taking sites back is not configured")
		}
		var req identityTakeBackRequest
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		ids, ok := selectedUUIDs(req.IdentityIDs, maxClosedSites)
		if !ok {
			return 0, nil, errStatus(http.StatusBadRequest, "name between 1 and 200 identities to take back, each by its ID")
		}
		items, records, err := a.takeBackItems(ctx, tenantID, ids)
		if err != nil {
			return 0, nil, err
		}
		if !req.Preview {
			principal, _ := r.Context().Value(principalCtxKey).(authz.Principal)
			if err := a.takeBackSites(ctx, tenantID, principal, items, records); err != nil {
				return 0, nil, err
			}
		}
		resp := identityTakeBackResponse{Preview: req.Preview, Items: items}
		if slices.ContainsFunc(items, func(i handOverItem) bool { return i.Result == siteTakeBackFailed }) {
			return 0, nil, &waitingAnswer{status: http.StatusOK, body: resp}
		}
		return http.StatusOK, resp, nil
	})
}

// takeBackItems says for each named site whether it can be taken back.
func (a *API) takeBackItems(ctx context.Context, tenantID string, ids []string) ([]handOverItem, map[string]store.HandedOverIdentity, error) {
	items, err := a.handOverItems(ctx, tenantID, ids)
	if err != nil {
		return nil, nil, err
	}
	records, err := a.store.HandOversOf(ctx, tenantID, ids)
	if err != nil {
		return nil, nil, err
	}
	for i := range items {
		item := &items[i]
		record, ok := records[item.IdentityID]
		if !ok {
			item.Result, item.Detail = siteNotHandedOver, "This site is not handed over."
			continue
		}
		at := record.At.UTC()
		item.HandedOverAt, item.HandedTo = &at, record.To
		refusal, err := a.takeBackRefusal(ctx, tenantID, item)
		if err != nil {
			return nil, nil, err
		}
		if refusal != "" {
			item.Result, item.Detail = siteCannotTakeBack, refusal
			continue
		}
		item.Result = siteWouldTakeBack
	}
	return items, records, nil
}

// takeBackRefusal says why a handed-over site cannot be taken back, or nothing.
func (a *API) takeBackRefusal(ctx context.Context, tenantID string, item *handOverItem) (string, error) {
	const startAgain = " Create a new identity for this site instead."
	if item.Certificate == nil || item.Certificate.NotAfter == nil || !item.Certificate.NotAfter.After(time.Now()) {
		return "The certificate of this site has ended." + startAgain, nil
	}
	certificate, err := a.store.GetCertificateByFingerprint(ctx, tenantID, item.Certificate.Fingerprint)
	if err != nil {
		return "", err
	}
	if certificate.Status != "active" {
		return "The certificate of this site is no longer active." + startAgain, nil
	}
	other, found, err := a.store.FindIdentityByName(ctx, tenantID, item.Name)
	if err != nil {
		return "", err
	}
	if found && other.ID != item.IdentityID {
		return "Another identity named " + strings.TrimSpace(other.Name) + " is in use. Close or hand over that one first.", nil
	}
	identity, err := a.store.GetIdentity(ctx, tenantID, item.IdentityID)
	if err != nil {
		return "", err
	}
	if targetID := targetIDFromIdentityAttrs(identity.Attributes); targetID != "" {
		if _, err := a.store.GetDeploymentTarget(ctx, tenantID, targetID); store.IsNotFound(err) {
			return "The destination of this site was removed." + startAgain, nil
		} else if err != nil {
			return "", err
		}
	}
	return "", nil
}

// takeBackSites checks every site before it changes the first one.
func (a *API) takeBackSites(ctx context.Context, tenantID string, principal authz.Principal, items []handOverItem, records map[string]store.HandedOverIdentity) error {
	for _, item := range items {
		if item.Result != siteWouldTakeBack {
			continue
		}
		if err := a.gateTransitionDecision(ctx, principal, tenantID, item.IdentityID, orchestrator.StateRenewing, true); err != nil {
			return err
		}
	}
	for i := range items {
		item := &items[i]
		if item.Result != siteWouldTakeBack {
			continue
		}
		record := records[item.IdentityID]
		to := orchestrator.State(record.From)
		if to == orchestrator.StateRenewing {
			// The renewal that was under way ended with the hand-over; the next
			// sweep starts another when it is due.
			to = orchestrator.StateDeployed
		}
		if err := a.orch.TakeBack(ctx, tenantID, item.IdentityID, to, takeBackReasonPrefix+record.To); err != nil {
			item.Result, item.Detail = siteTakeBackFailed, "The site could not be taken back: "+closeFailure(err)+" Repeat the command."
			continue
		}
		item.Result, item.State = siteTakenBack, string(to)
	}
	return nil
}
