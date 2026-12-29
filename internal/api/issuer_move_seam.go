// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"errors"
	"net/http"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/store"
)

// A licensed program that moves many sites in waves drives the ordinary moves
// between authorities through these methods, so that each site is planned,
// approved, installed, checked and taken back as if a person had done it on the
// move's own pages. Every method holds the caller to the rights those pages ask
// for, with the rights the caller has at that moment.

// MoveSite is one place where a certificate of an authority is installed.
type MoveSite struct {
	Key, Kind, Name, Place, Fingerprint, OwnerID, Address, Reason string
}

// MoveChoice names one site of a move.
type MoveChoice struct {
	Key       string
	Confirmed bool
	// VerifyAddress is where the site's listener is checked, for a found site.
	VerifyAddress string
}

// MoveRequest is a move of named sites from one issuer to another authority.
type MoveRequest struct {
	Issuer, ToSource, ToID, ProfileName, OwnerID, Connector, HostProfile, Reason, PreviewDigest string
	Sites                                                                                       []MoveChoice
}

// MovePlanSite says what the move would do at one site.
type MovePlanSite struct {
	Key, Name, Place, Reason string
	Movable                  bool
}

// MovePlan is the free move preview of a request.
type MovePlan struct {
	Digest           string
	Sites            []MovePlanSite
	Movable, Blocked int
}

// MoveSiteStatus is where one site of a started move stands.
type MoveSiteStatus struct {
	Ordinal                         int
	Key, Name, Place, State, Detail string
	IdentityID, ApprovalRequestID   string
	CanRetry, CanRollback           bool
}

// MoveStatus is a started move.
type MoveStatus struct {
	ID, CreatedBy string
	Sites         []MoveSiteStatus
}

// Moved says whether every site the move could take serves or holds the new certificate.
func (s MoveStatus) Moved() bool {
	for _, site := range s.Sites {
		if site.State != issuerStateServed && site.State != issuerStateCannotMove {
			return false
		}
	}
	return len(s.Sites) > 0
}

func (r MoveRequest) internal() (issuerMoveRequest, error) {
	req := issuerMoveRequest{issuerMoveSelector: issuerMoveSelector{Issuer: r.Issuer},
		ToIssuer: endpointIssuerRequest{Source: r.ToSource, ID: r.ToID}, ProfileName: r.ProfileName, OwnerID: r.OwnerID,
		Connector: r.Connector, HostProfile: r.HostProfile, Reason: r.Reason, PreviewDigest: r.PreviewDigest}
	for _, site := range r.Sites {
		req.Sites = append(req.Sites, issuerMoveChoice{Key: site.Key, Confirmed: site.Confirmed, VerifyAddress: site.VerifyAddress})
	}
	if len(req.Sites) == 0 || len(req.Sites) > maxEndpointBindingBatch {
		return req, errStatus(http.StatusBadRequest, "a move names 1 to 100 sites")
	}
	if req.ToIssuer.Source == "" || req.ToIssuer.ID == "" {
		return req, errStatus(http.StatusBadRequest, "choose the authority that issues the replacements")
	}
	if req.Reason == "" {
		req.Reason = "move to another certificate authority"
	}
	return req, nil
}

func moveRights(ctx context.Context, tenantID string) error {
	if err := requireEndpointIssuancePermission(ctx, tenantID); err != nil {
		return err
	}
	return requireTenantReads(ctx, tenantID, authz.DiscoveryRead, authz.CertsRead)
}

// MoveSitesOfIssuer lists every place where the certificates of one issuer are installed.
// A move takes up to 100 of them.
func (a *API) MoveSitesOfIssuer(ctx context.Context, tenantID, issuer string) ([]MoveSite, error) {
	if err := requireTenantReads(ctx, tenantID, authz.DiscoveryRead, authz.CertsRead); err != nil {
		return nil, err
	}
	list, err := a.issuerSites(ctx, tenantID, issuerMoveSelector{Issuer: issuer})
	if err != nil {
		return nil, err
	}
	out := make([]MoveSite, 0, len(list.Items))
	for _, s := range list.Items {
		reason := ""
		if s.Kind == issuerSiteCannotMove {
			reason = s.Reason
		}
		out = append(out, MoveSite{Key: s.Key, Kind: s.Kind, Name: s.Name, Place: issuerSitePlace(s), Fingerprint: s.Fingerprint,
			OwnerID: s.OwnerID, Address: s.Address, Reason: reason})
	}
	return out, nil
}

// PlanIssuerMove is the free preview of a move. It changes nothing.
func (a *API) PlanIssuerMove(r *http.Request, tenantID string, req MoveRequest) (MovePlan, error) {
	if err := moveRights(r.Context(), tenantID); err != nil {
		return MovePlan{}, err
	}
	in, err := req.internal()
	if err != nil {
		return MovePlan{}, err
	}
	preview, _, err := a.planIssuerMove(r, tenantID, in)
	if err != nil {
		return MovePlan{}, err
	}
	named := map[string]bool{}
	for _, choice := range in.Sites {
		named[choice.Key] = true
	}
	out := MovePlan{Digest: preview.Digest, Movable: preview.Movable, Blocked: preview.Blocked}
	for _, item := range preview.Items {
		if named[item.Key] {
			out.Sites = append(out.Sites, MovePlanSite{Key: item.Key, Name: item.Name, Place: issuerSitePlace(item.issuerSite),
				Movable: item.Movable, Reason: item.Reason})
		}
	}
	return out, nil
}

// StartPlannedIssuerMove starts the move that PlanIssuerMove described. ctx
// carries the person; the same person and digest give the same move.
func (a *API) StartPlannedIssuerMove(ctx context.Context, r *http.Request, tenantID string, req MoveRequest) (MoveStatus, error) {
	if err := moveRights(ctx, tenantID); err != nil {
		return MoveStatus{}, err
	}
	in, err := req.internal()
	if err != nil {
		return MoveStatus{}, err
	}
	view, err := a.startReviewedIssuerMove(r.WithContext(ctx), tenantID, in)
	if err != nil {
		return MoveStatus{}, err
	}
	return moveStatus(view), nil
}

// IssuerMoveStatus reads a move; found is false when no such move was recorded.
func (a *API) IssuerMoveStatus(ctx context.Context, tenantID, id string) (status MoveStatus, found bool, err error) {
	if err := requireTenantReads(ctx, tenantID, authz.DiscoveryRead, authz.CertsRead); err != nil {
		return MoveStatus{}, false, err
	}
	if _, err := a.store.GetIssuerMove(ctx, tenantID, id); errors.Is(err, store.ErrIssuerMoveNotFound) {
		return MoveStatus{}, false, nil
	} else if err != nil {
		return MoveStatus{}, false, err
	}
	view, err := a.issuerMoveDetail(ctx, tenantID, id)
	return moveStatus(view), err == nil, err
}

// ContinueIssuerMoveAs runs what is left of a move: retries and approvals. Only
// the person who reviewed the move may, as on the move's own page.
func (a *API) ContinueIssuerMoveAs(ctx context.Context, tenantID, id string) (MoveStatus, error) {
	if err := requireEndpointIssuancePermission(ctx, tenantID); err != nil {
		return MoveStatus{}, err
	}
	move, err := a.store.GetIssuerMove(ctx, tenantID, id)
	if errors.Is(err, store.ErrIssuerMoveNotFound) {
		return MoveStatus{}, errStatus(http.StatusNotFound, "move not found")
	} else if err != nil {
		return MoveStatus{}, err
	}
	if principal, _ := ctx.Value(principalCtxKey).(authz.Principal); principal.Subject != move.CreatedBy {
		return MoveStatus{}, errStatus(http.StatusForbidden, "only "+move.CreatedBy+", who started this move, can continue it")
	}
	if err := a.advanceIssuerMove(ctx, tenantID, move, nil); err != nil {
		return MoveStatus{}, err
	}
	view, err := a.issuerMoveDetail(ctx, tenantID, id)
	return moveStatus(view), err
}

// RollbackIssuerMoveAs takes back every installed site of a move.
func (a *API) RollbackIssuerMoveAs(ctx context.Context, tenantID, id, idempotencyKey, reason string) (MoveStatus, error) {
	if err := requireEndpointIssuancePermission(ctx, tenantID); err != nil {
		return MoveStatus{}, err
	}
	_, body, err := a.undoIssuerMove(ctx, tenantID, id, idempotencyKey, issuerMoveActionRequest{Reason: reason})
	if err != nil {
		return MoveStatus{}, err
	}
	view, _ := body.(issuerMoveView)
	return moveStatus(view), nil
}

func moveStatus(v issuerMoveView) MoveStatus {
	out := MoveStatus{ID: v.ID, CreatedBy: v.CreatedBy, Sites: make([]MoveSiteStatus, 0, len(v.Sites))}
	for _, s := range v.Sites {
		out.Sites = append(out.Sites, MoveSiteStatus{Ordinal: s.Ordinal, Key: s.Key, Name: s.Name, Place: s.Place, State: s.State,
			Detail: firstNonEmpty(s.Detail, s.RollbackRefused), IdentityID: s.IdentityID, ApprovalRequestID: s.ApprovalRequestID,
			CanRetry: s.CanRetry, CanRollback: s.CanRollback})
	}
	return out
}
