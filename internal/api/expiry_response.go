// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/cbom"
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

func (a *API) expiryReviewActor(r *http.Request, tenant string) (string, error) {
	ctx := r.Context()
	p, _ := ctx.Value(principalCtxKey).(authz.Principal)
	scope := authz.Scope{TenantID: tenant}
	for _, perm := range []authz.Permission{authz.NotificationsRead, authz.NotificationsWrite, authz.CertsRead, authz.IdentitiesRead, authz.ConnectorsRead} {
		if !p.Can(perm, scope) || a.checkABAC(ctx, r, p, perm, scope) != nil {
			return "", errStatus(http.StatusForbidden, "Resolving a warning requires notification read and write access plus certificate, identity and connector read access.")
		}
	}
	return requestPrincipalSubject(ctx)
}

func (a *API) addExpiryRenewalPath(r *http.Request, tenant string, id int64, response *notificationResponse) error {
	actor, err := a.expiryReviewActor(r, tenant)
	if err != nil {
		return err
	}
	reply := response.Response
	if reply == nil || !reply.Assigned || reply.State != "accepted" {
		return errStatus(http.StatusForbidden, "Only the assigned responder can check the renewal path on an accepted expiry warning.")
	}
	facts, err := a.store.ExpiryRecoveryApplications(r.Context(), tenant, id, privacyref.SubjectRef(tenant, actor))
	if err != nil || len(facts) == 0 {
		return err
	}
	if len(facts) > 1 {
		if reply.AcceptedAt != nil && (reply.Recovery == nil || reply.Recovery.State == "reopened") {
			reply.Shared = sharedReplacement(time.Now().UTC(), *reply.AcceptedAt, tenant, response.CertificateID, facts)
		}
		return nil
	}
	f := facts[0]
	if f.Review.ReviewID == "" || !cbom.ExpiryRenewalPath(tenant, response.CertificateID, f) {
		return err
	}
	original := f.Previous.Fingerprint
	if n := len(f.ExpiryAncestors); n > 0 {
		original = f.ExpiryAncestors[n-1].Fingerprint
	}
	reply.RenewalPath = &expiryRenewalPath{IdentityID: f.ID, SuccessorID: f.Current.ID, ReviewID: f.Review.ReviewID, Original: original, Previous: f.Previous.Fingerprint, Current: f.Current.Fingerprint, Renewals: 1 + len(f.ExpiryAncestors)}
	return nil
}

// This short-lived review is returned only on an explicit read by the
// assigned responder. It is neither a persistent receipt nor permission to
// write. Resolution obtains the evidence again and compares its digest.
type sharedExpiryApplication struct {
	IdentityID  string `json:"identity_id"`
	Name        string `json:"name"`
	SuccessorID string `json:"successor_id"`
	ReviewID    string `json:"review_id"`
	Current     string `json:"current_fingerprint"`
	Servers     int    `json:"servers"`
	Renewals    int    `json:"renewals"`
}
type sharedExpiryReview struct {
	Applications []sharedExpiryApplication `json:"applications"`
	Servers      int                       `json:"servers"`
	Evidence     string                    `json:"evidence_sha256"`
	ValidUntil   time.Time                 `json:"valid_until"`
}

func sharedReplacement(now, accepted time.Time, tenant, original string, facts []store.ApplicationIdentityFacts) *sharedExpiryReview {
	proof, ok := cbom.ExpiryRecoveryScope(now, accepted, tenant, original, facts)
	if !ok || len(proof.Applications) < 2 {
		return nil
	}
	result := &sharedExpiryReview{Servers: proof.Servers, Evidence: proof.EvidenceSHA256, ValidUntil: now.Add(cbom.ApplicationObservationLifetime)}
	for i, p := range proof.Applications {
		f := facts[i]
		result.Applications = append(result.Applications, sharedExpiryApplication{IdentityID: p.IdentityID, Name: f.Name, SuccessorID: p.SuccessorID, ReviewID: p.ReviewID, Current: f.Current.Fingerprint, Servers: p.Servers, Renewals: 1 + len(f.ExpiryAncestors)})
		if f.Current.NotAfter.Before(result.ValidUntil) {
			result.ValidUntil = *f.Current.NotAfter
		}
		v := cbom.EvaluateApplication(now, tenant, f.Bound, f.Review, f.Members, f.Current, f.Previous, true, f.Delivery, f.Readings)
		for _, b := range v.Backends {
			if end := b.CheckedAt.Add(cbom.ApplicationObservationLifetime); end.Before(result.ValidUntil) {
				result.ValidUntil = end
			}
		}
	}
	return result
}

type expiryRecoveryReceipt struct {
	State          string     `json:"state"`
	Version        string     `json:"version"`
	Servers        int        `json:"servers"`
	EvidenceSHA256 string     `json:"evidence_sha256"`
	ResolvedAt     time.Time  `json:"resolved_at"`
	ReopenedAt     *time.Time `json:"reopened_at,omitempty"`
}

// A renewal path proves retained issuance links, never live delivery.
// It is scoped to an assigned responder's explicit detail request.
type expiryRenewalPath struct {
	IdentityID  string `json:"identity_id"`
	SuccessorID string `json:"successor_id"`
	ReviewID    string `json:"review_id"`
	Original    string `json:"original_fingerprint"`
	Previous    string `json:"previous_fingerprint"`
	Current     string `json:"current_fingerprint"`
	Renewals    int    `json:"renewals"`
}

type expiryResponse struct {
	Shared      *sharedExpiryReview    `json:"shared_recovery,omitempty"`
	RenewalPath *expiryRenewalPath     `json:"renewal_path,omitempty"`
	Recovery    *expiryRecoveryReceipt `json:"recovery,omitempty"`
	State       string                 `json:"state"`
	DueAt       time.Time              `json:"due_at"`
	Responder   string                 `json:"responder,omitempty"`
	Actor       string                 `json:"actor,omitempty"`
	At          *time.Time             `json:"decided_at,omitempty"`
	AcceptedAt  *time.Time             `json:"accepted_at,omitempty"`
	NextID      string                 `json:"next_id,omitempty"`
	Assigned    bool                   `json:"assigned_to_you,omitempty"`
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
	if saved := row.ExpiryRecovery; saved != nil {
		r.Recovery = &expiryRecoveryReceipt{State: saved.State, Version: saved.Version, Servers: saved.Servers, EvidenceSHA256: saved.EvidenceSHA256, ResolvedAt: saved.ResolvedAt, ReopenedAt: saved.ReopenedAt}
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

//trstctl:mutation
func (a *API) resolveExpiryNotice(w http.ResponseWriter, r *http.Request) {
	tenant, _ := a.tenant(r)
	actor, err := a.expiryReviewActor(r, tenant)
	if err != nil {
		a.writeError(w, err)
		return
	}
	id, err := notificationPathID(r, tenant)
	if err != nil {
		a.writeError(w, err)
		return
	}
	var input orchestrator.ExpirySelection
	if err := decodeJSONWithLimitOptions(r, &input, defaultRESTJSONBodyLimit, true); err != nil {
		a.writeError(w, errWithStatus(http.StatusBadRequest, err))
		return
	}
	if input.SharedEvidence != "" {
		if _, err := hex.DecodeString(input.SharedEvidence); err != nil || len(input.SharedEvidence) != 64 {
			a.writeError(w, errStatus(http.StatusBadRequest, "Review all linked applications together and supply the resulting evidence digest."))
			return
		}
	}
	if _, err := hex.DecodeString(input.Fingerprint); err != nil || len(input.Fingerprint) != 64 || !validUUIDText(input.IdentityID) || !validUUIDText(input.SuccessorID) ||
		strings.TrimSpace(input.ReviewID) == "" || len(input.ReviewID) > 256 || input.PreviousVersion != "" && !validUUIDText(input.PreviousVersion) {
		a.writeError(w, errStatus(http.StatusBadRequest, "Select the current identity, certificate, fingerprint and reviewed servers for this warning."))
		return
	}
	raw, err := json.Marshal(input)
	if err != nil {
		a.writeError(w, err)
		return
	}
	binding := crypto.SHA256Hex([]byte(fmt.Sprintf("expiry-resolution/v1\x00%d\x00%s\x00%s", id, actor, raw)))
	a.mutateDurableBound(w, r, r.Header.Get("Idempotency-Key"), binding, func(ctx context.Context, tenant string) (int, any, error) {
		if a.expiryOwners == nil || a.expiryOwners() == nil || a.orch == nil || a.store == nil {
			return 0, nil, errStatus(http.StatusServiceUnavailable, "personal expiry responses are not configured")
		}
		err := a.orch.ResolveExpiry(ctx, tenant, id, a.expiryOwners(), actor, input)
		switch {
		case errors.Is(err, orchestrator.ErrExpiryResponder):
			return 0, nil, errStatus(http.StatusForbidden, orchestrator.ErrExpiryResponder.Error())
		case errors.Is(err, orchestrator.ErrExpiryUnverified):
			return 0, nil, errStatus(http.StatusConflict, orchestrator.ErrExpiryUnverified.Error())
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
	})
}
