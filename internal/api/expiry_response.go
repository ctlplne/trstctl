// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/privacyref"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/tenantview"
)

func WithExpiryOwners(resolve func() *notify.ExpiryOwners) Option {
	return func(c *config) { c.expiryOwners = resolve }
}

// ExpiryRoleRegistry gives the scheduler the same static role definitions
// as the request path. Tenant-defined grants are checked inside the decision.
func (a *API) ExpiryRoleRegistry() *authz.Registry {
	if a == nil {
		return nil
	}
	return a.roles
}

type expiryResponse struct {
	State      string     `json:"state"`
	DueAt      time.Time  `json:"due_at"`
	Responder  string     `json:"responder,omitempty"`
	Actor      string     `json:"actor,omitempty"`
	At         *time.Time `json:"decided_at,omitempty"`
	AcceptedAt *time.Time `json:"accepted_at,omitempty"`
	NextID     string     `json:"next_id,omitempty"`
	Assigned   bool       `json:"assigned_to_you,omitempty"`
}

func responseForExpiry(row store.NotificationOutboxRecord, alert notify.Alert) *expiryResponse {
	if row.Destination != notify.DestinationExpiryOwner || alert.Response == nil {
		return nil
	}
	r := &expiryResponse{State: row.Decision, DueAt: alert.Response.DueAt, Responder: row.Responder, Actor: row.DecidedBy, At: row.DecidedAt, AcceptedAt: row.ExpiryAcceptedAt}
	if r.State == "" {
		r.State = "waiting"
	}
	// A past acceptance belongs to the prior assignment. The replacement
	// can be awaiting attestation or delivery, so a link may arrive later.
	if row.ExpiryTransferred && (r.State == "waiting" || r.State == "accepted") {
		r.State = "changed"
	}
	if row.NextNoticeID != nil {
		r.NextID = strconv.FormatInt(tenantview.MaskID(row.TenantID, tenantview.OutboxID, *row.NextNoticeID), 10)
	}
	return r
}

func responseForCaller(ctx context.Context, row store.NotificationOutboxRecord) notificationResponse {
	r := toNotificationResponse(row)
	if r.Response != nil {
		p, ok := ctx.Value(principalCtxKey).(authz.Principal)
		r.Response.Assigned = !row.ExpiryTransferred && (r.Response.State == "waiting" || r.Response.State == "accepted") && ok && p.Subject != "" && p.Can(authz.NotificationsWrite, authz.Scope{TenantID: row.TenantID}) && row.ResponderRef == privacyref.SubjectRef(row.TenantID, p.Subject)
	}
	return r
}

//trstctl:mutation
func (a *API) acceptExpiryNotice(w http.ResponseWriter, r *http.Request) {
	binding, decision, err := a.expiryDecision(r, false)
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.mutateDurableBound(w, r, r.Header.Get("Idempotency-Key"), binding, decision)
}

//trstctl:mutation
func (a *API) handOffExpiryNotice(w http.ResponseWriter, r *http.Request) {
	binding, decision, err := a.expiryDecision(r, true)
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.mutateDurableBound(w, r, r.Header.Get("Idempotency-Key"), binding, decision)
}

func (a *API) expiryDecision(r *http.Request, handoff bool) (string, func(context.Context, string) (int, any, error), error) {
	tenant, _ := a.tenant(r)
	id, err := notificationPathID(r, tenant)
	if err != nil {
		return "", nil, err
	}
	actor, err := requestPrincipalSubject(r.Context())
	if err != nil {
		return "", nil, err
	}
	binding := crypto.SHA256Hex([]byte(fmt.Sprintf("expiry-response/v1\x00%d\x00%t\x00%s", id, handoff, actor)))
	return binding, func(ctx context.Context, tenant string) (int, any, error) {
		if a.expiryOwners == nil || a.expiryOwners() == nil || a.orch == nil || a.store == nil {
			return 0, nil, errStatus(http.StatusServiceUnavailable, "personal expiry responses are not configured")
		}
		err := a.orch.RespondToExpiryWithRoles(ctx, tenant, id, a.expiryOwners(), actor, handoff, a.roles)
		switch {
		case errors.Is(err, orchestrator.ErrExpiryResponder):
			return 0, nil, errStatus(http.StatusForbidden, orchestrator.ErrExpiryResponder.Error())
		case errors.Is(err, orchestrator.ErrExpiryBackupAccess):
			return 0, nil, errStatus(http.StatusConflict, orchestrator.ErrExpiryBackupAccess.Error())
		case errors.Is(err, orchestrator.ErrExpiryBackup):
			return 0, nil, errStatus(http.StatusConflict, orchestrator.ErrExpiryBackup.Error())
		case errors.Is(err, orchestrator.ErrExpiryState):
			return 0, nil, errStatus(http.StatusConflict, orchestrator.ErrExpiryState.Error())
		case err != nil:
			return 0, nil, err
		}
		row, err := a.store.GetNotificationOutbox(ctx, tenant, id)
		if err != nil {
			return 0, nil, err
		}
		return http.StatusOK, responseForCaller(ctx, row), nil
	}, nil
}

func (a *API) nextExpiryReply(ctx context.Context, tenantID string) (*notificationResponse, error) {
	p, ok := ctx.Value(principalCtxKey).(authz.Principal)
	if !ok || p.Subject == "" || !p.Can(authz.NotificationsWrite, authz.Scope{TenantID: tenantID}) {
		return nil, nil
	}
	row, err := a.store.NextExpiryReply(ctx, tenantID, privacyref.SubjectRef(tenantID, p.Subject))
	if err != nil || row == nil {
		return nil, err
	}
	reply := responseForCaller(ctx, *row)
	if reply.Response == nil || !reply.Response.Assigned || reply.Response.State != "waiting" {
		return nil, errStatus(http.StatusInternalServerError, "inconsistent personal expiry request")
	}
	return &reply, nil
}
