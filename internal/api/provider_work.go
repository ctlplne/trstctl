// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	guuid "github.com/google/uuid"

	"trstctl.com/trstctl/internal/auth"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// A provider's staff work in a customer's workspace for a limited time, with a role that the
// customer allowed for the provider, and under their own name: the subject of every event names
// the person and says that they are the provider's.

// providerWorkSource marks a browser session that a work session opened.
const providerWorkSource = "provider"

const (
	defaultProviderWorkMinutes = 60
	maxProviderWorkMinutes     = 8 * 60
	maxProviderWorkReason      = 500
	maxProviderWorkRoles       = 10
	// maxProviderWorkSignIn bounds one sign-in to a work session. Entering again takes a
	// sign-in of the provider that its identity provider confirmed in the last 15 minutes, so
	// a person it refuses is out within an hour, with or without a connected directory.
	maxProviderWorkSignIn = 45 * time.Minute
)

var (
	// ErrProviderWorkRefused is a role that the customer has not allowed for the provider.
	ErrProviderWorkRefused = errors.New("the customer does not allow its provider to work with this role")
	// ErrProviderWorkInvalid is a request that cannot open a work session.
	ErrProviderWorkInvalid = errors.New("the work session request is not complete")
	// ErrProviderWorkClosed is a work session that has ended or is somebody else's.
	ErrProviderWorkClosed = errors.New("this work session has ended; open a new one")
)

// ProviderWorkRequest is what the Provider plane asks for on behalf of a signed-in operator.
type ProviderWorkRequest struct {
	OperatorID, Operator, Role, Reason string
	Minutes                            int
}

// ProviderWorkService is how the Provider plane opens and enters work sessions.
type ProviderWorkService interface {
	OpenProviderWork(ctx context.Context, tenantID string, req ProviderWorkRequest) (store.ProviderWork, error)
	EnterProviderWork(w http.ResponseWriter, r *http.Request, tenantID, operatorID, workID string) error
	EndProviderOperator(ctx context.Context, tenantID string, leaver ProviderLeaver) (ProviderLeft, error)
}

// ProviderWorkGate answers whether the Provider plane still lets an operator work in a tenant.
type ProviderWorkGate func(ctx context.Context, operatorID, tenantID string) (bool, error)

// WithProviderWorkGate asks the Provider plane on every request of a work session, so that a
// grant taken away or an operator switched off ends the session.
func WithProviderWorkGate(gate ProviderWorkGate) Option {
	return func(c *config) { c.providerWorkGate = gate }
}

// OpenProviderWork records a work session if the customer allows the role.
func (a *API) OpenProviderWork(ctx context.Context, tenantID string, req ProviderWorkRequest) (store.ProviderWork, error) {
	req.Operator, req.Role, req.Reason = strings.TrimSpace(req.Operator), strings.TrimSpace(req.Role), strings.TrimSpace(req.Reason)
	if req.Minutes == 0 {
		req.Minutes = defaultProviderWorkMinutes
	}
	if a.store == nil || a.orch == nil || req.OperatorID == "" || req.Operator == "" {
		return store.ProviderWork{}, fmt.Errorf("%w: it needs a signed-in operator", ErrProviderWorkInvalid)
	}
	if req.Reason == "" || len(req.Reason) > maxProviderWorkReason {
		return store.ProviderWork{}, fmt.Errorf("%w: give a reason of at most %d characters; the customer reads it", ErrProviderWorkInvalid, maxProviderWorkReason)
	}
	if req.Minutes < 1 || req.Minutes > maxProviderWorkMinutes {
		return store.ProviderWork{}, fmt.Errorf("%w: choose between 1 and %d minutes", ErrProviderWorkInvalid, maxProviderWorkMinutes)
	}
	own, _, err := a.store.ProviderPermissionsFor(ctx, tenantID)
	if err != nil {
		return store.ProviderWork{}, err
	}
	if !slices.Contains(own.WorkRoles, req.Role) {
		return store.ProviderWork{}, fmt.Errorf("%w: ask the customer's administrator to allow it on their provider permissions page", ErrProviderWorkRefused)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	change := projections.ProviderWorkChanged{ID: guuid.NewString(), OperatorID: req.OperatorID, Operator: req.Operator,
		Role: req.Role, Reason: req.Reason, At: now, ExpiresAt: now.Add(time.Duration(req.Minutes) * time.Minute)}
	ctx = events.ContextWithActor(ctx, events.Actor{Subject: authz.ProviderSubject(req.Operator)})
	if err := a.orch.OpenProviderWork(ctx, tenantID, change); err != nil {
		return store.ProviderWork{}, err
	}
	return store.ProviderWork{ID: change.ID, OperatorID: change.OperatorID, Operator: change.Operator,
		Role: change.Role, Reason: change.Reason, OpenedAt: change.At, ExpiresAt: change.ExpiresAt}, nil
}

// providerWork finds one work session of a tenant that still admits its operator: it has not
// ended or run out, and the tenant still allows its role.
func (a *API) providerWork(ctx context.Context, tenantID, id string) (store.ProviderWork, bool, error) {
	if a.store == nil || id == "" {
		return store.ProviderWork{}, false, nil
	}
	own, _, err := a.store.ProviderPermissionsFor(ctx, tenantID)
	if err != nil {
		return store.ProviderWork{}, false, err
	}
	for _, work := range own.Work {
		if work.ID == id {
			open, err := providerWorkOpen(ctx, own, work, a.providerWorkGate, tenantID)
			return work, open, err
		}
	}
	return store.ProviderWork{}, false, nil
}

// providerWorkOpen says whether a session still admits its operator: it has not ended or run
// out, the tenant still allows its role, and the Provider plane still lets the operator in.
func providerWorkOpen(ctx context.Context, own store.ProviderPermissions, work store.ProviderWork, gate ProviderWorkGate, tenantID string) (bool, error) {
	if !work.Open(time.Now()) || !slices.Contains(own.WorkRoles, work.Role) {
		return false, nil
	}
	if gate == nil {
		return true, nil
	}
	return gate(ctx, work.OperatorID, tenantID)
}

// ProviderWorkStillOpen is providerWorkOpen for a part of the control plane that holds only the
// store, such as the redemption of an enrollment token.
func ProviderWorkStillOpen(ctx context.Context, st *store.Store, gate ProviderWorkGate, tenantID, id string) (bool, error) {
	own, _, err := st.ProviderPermissionsFor(ctx, tenantID)
	if err != nil {
		return false, err
	}
	for _, work := range own.Work {
		if work.ID == id {
			return providerWorkOpen(ctx, own, work, gate, tenantID)
		}
	}
	return false, nil
}

// EnterProviderWork signs the operator's browser into the tenant's console for one of their own
// open work sessions.
func (a *API) EnterProviderWork(w http.ResponseWriter, r *http.Request, tenantID, operatorID, workID string) error {
	if a.auth == nil || a.auth.Sessions == nil {
		return fmt.Errorf("%w: this installation has no browser sign-in for the workspace", ErrProviderWorkInvalid)
	}
	work, open, err := a.providerWork(r.Context(), tenantID, workID)
	if err != nil {
		return err
	}
	if !open || work.OperatorID != operatorID {
		return ErrProviderWorkClosed
	}
	until := work.ExpiresAt
	if next := time.Now().Add(maxProviderWorkSignIn); next.Before(until) {
		until = next
	}
	token, err := a.auth.Sessions.IssueSignIn(r.Context(), auth.SignIn{
		Subject: authz.ProviderSubject(work.Operator), TenantID: tenantID, Roles: []string{work.Role},
		Source: providerWorkSource, ProviderWorkID: work.ID, ExpiresAt: until,
	})
	if err != nil {
		return err
	}
	csrf, err := auth.RandomState()
	if err != nil {
		return err
	}
	a.setSessionCookie(w, token)
	a.setCSRFCookie(w, csrf)
	return nil
}

// endProviderWork lets the tenant end a provider's work session at once.
//
//trstctl:mutation
func (a *API) endProviderWork(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	a.mutate(w, r, r.Header.Get("Idempotency-Key"), func(ctx context.Context, tenantID string) (int, any, error) {
		own, _, err := a.store.ProviderPermissionsFor(ctx, tenantID)
		if err != nil {
			return 0, nil, err
		}
		for _, work := range own.Work {
			if work.ID != id {
				continue
			}
			if work.EndedAt == nil {
				now := time.Now().UTC().Truncate(time.Microsecond)
				if err := a.orch.EndProviderWork(ctx, tenantID, projections.ProviderWorkChanged{ID: id, OperatorID: work.OperatorID,
					Operator: work.Operator, At: now, ExpiresAt: work.ExpiresAt, EndedBy: principalSubject(ctx)}); err != nil {
					return 0, nil, err
				}
				if err := a.store.ExpireProviderWorkBootstrapTokens(ctx, tenantID, id); err != nil {
					return 0, nil, err
				}
				if err := a.endProviderAccess(ctx, tenantID, work, principalSubject(ctx), r.Header.Get("Idempotency-Key")); err != nil {
					return 0, nil, err
				}
				work.EndedAt, work.EndedBy = &now, principalSubject(ctx)
			}
			return http.StatusOK, work, nil
		}
		return 0, nil, errStatus(http.StatusNotFound, "no work session of your provider has this ID")
	})
}

// endProviderAccess ends what the operator of an ended work session still holds in the
// tenant outside the browser session: privileged sessions, SSH certificates, waiting requests
// and project memberships. The session's list says what was ended.
func (a *API) endProviderAccess(ctx context.Context, tenantID string, work store.ProviderWork, actor, idempotencyKey string) error {
	ender, ok := a.pam.(MemberAccessEnder)
	if !ok {
		return nil
	}
	ended, err := ender.EndMemberAccess(ctx, tenantID, authz.ProviderSubject(work.Operator), actor, "the work session ended", idempotencyKey)
	if err != nil {
		return err
	}
	if ended.PAMSessions+ended.SSHCertificates+ended.ApprovalRequests+ended.SecretProjects == 0 {
		return nil
	}
	return a.orch.RecordProviderWorkAction(ctx, tenantID, projections.ProviderWorkChanged{ID: work.ID, At: time.Now().UTC().Truncate(time.Microsecond),
		Action: fmt.Sprintf("Ended with the session: %d privileged sessions, %d SSH certificates, %d waiting requests, %d project memberships",
			ended.PAMSessions, ended.SSHCertificates, ended.ApprovalRequests, ended.SecretProjects),
		Path: "/api/v1/tenant/provider-work/" + work.ID + "/end"})
}

// providerWorkChangeList is one page of what a work session changed.
type providerWorkChangeList struct {
	Items      []store.ProviderWorkAction `json:"items"`
	NextCursor string                     `json:"next_cursor,omitempty"`
}

// listProviderWorkChanges pages through every change of one work session, open or ended.
func (a *API) listProviderWorkChanges(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	limit, err := pageLimit(r)
	if err != nil {
		a.writeError(w, errWithStatus(http.StatusBadRequest, err))
		return
	}
	var after uint64
	if cursor := r.URL.Query().Get("cursor"); cursor != "" {
		text, err := decodeStringCursor(cursor)
		if err == nil {
			after, err = strconv.ParseUint(text, 10, 63)
		}
		if err != nil {
			a.writeError(w, errStatus(http.StatusBadRequest, "invalid cursor"))
			return
		}
	}
	changes, err := a.store.ListProviderWorkChanges(r.Context(), tenantID, r.PathValue("id"), after, limit+1)
	if err != nil {
		a.writeError(w, err)
		return
	}
	page := providerWorkChangeList{Items: []store.ProviderWorkAction{}}
	for i, change := range changes {
		if i == limit {
			page.NextCursor = encodeStringCursor(strconv.FormatUint(changes[i-1].Sequence, 10))
			break
		}
		page.Items = append(page.Items, change.ProviderWorkAction)
	}
	a.writeJSON(w, http.StatusOK, page)
}

// providerWorkRefusedPermissions are the rights a work session never uses to change anything:
// they decide who gets in and what a provider may do.
var providerWorkRefusedPermissions = []authz.Permission{
	authz.Wildcard, authz.AccessWrite, authz.AccessApprove, authz.AccessRoleAssign, authz.ProviderPermissionsWrite, "",
	// A change set writes members and roles, and so do a secrets project's members.
	authz.ChangesWrite, authz.SecretsMembersManage,
	// What an organization shares with a center, and who reads the estate, stays with it.
	authz.EstateManage,
	// Who decides an access review is the customer's reviewer.
	authz.AccessReview,
}

const providerWorkRefusal = "a provider's work session cannot approve requests, change who gets in, " +
	"make credentials or change what the provider may do; ask one of the customer's administrators"

// providerWorkOutlives names, by operation, what would go on working after the work session
// ended: a delivery, signed or opened with a key, to an address that the caller chooses.
var providerWorkOutlives = map[string]string{ // #nosec G101 -- names of operations and plain words, no credential (CWE-798)
	"putAuditFeed":                   "an audit stream and its key",
	"registerObserver":               "an observer that receives events, signed with a key",
	"updateObserver":                 "an observer that receives events, signed with a key",
	"createNotificationChannel":      "a notification channel and its secret",
	"updateNotificationChannel":      "a notification channel and its secret",
	"createComplianceReportSchedule": "a scheduled report delivery and its key",
	"createCMDBSyncInstance":         "a continuous ServiceNow write and its credential",
	"updateCMDBSyncInstance":         "a continuous ServiceNow write and its credential",
	"setCMDBSyncCredential":          "a continuous ServiceNow write and its credential",
	"setADCSForestSchedule":          "recurring directory reads through a forest relay",
	"setEstateInstallationSchedule":  "recurring collection with the installation's credential",
	"enableCMDBSyncInstance":         "a continuous ServiceNow write and its credential",
	"enrollPolicySite":               "a center that other installations accept",
	"acceptPolicyCenter":             "a center whose offers this installation takes",
	"createOrderedRollout":           "an order that gives copies of a private key to named agents at every renewal",
	"updateOrderedRollout":           "an order that gives copies of a private key to named agents at every renewal",
	"createConnectorTarget":          "a deployment target, to which every renewal delivers",
	"updateConnectorTarget":          "a deployment target, to which every renewal delivers",
	"registerPAMTarget":              "a system that later sessions open with a stored password",
	"updatePAMTarget":                "a system that later sessions open with a stored password",
	"createACMEDNS01ProviderConfig":  "a DNS provider that every renewal signs in to",
	"updateACMEDNS01ProviderConfig":  "a DNS provider that every renewal signs in to",
	"putMDMPollSchedule":             "a schedule that signs in to a device service",
	"putCMDBReconcileSchedule":       "a schedule that signs in to an inventory service",
	"putTicketIntakeSchedule":        "a schedule that signs in to a ticket service",
}

// refuseSelfDeliveryInWorkSession refuses, in a work session, a secret sync that goes on
// sending by itself after the session ends.
func refuseSelfDeliveryInWorkSession(ctx context.Context, mode string) error {
	principal, err := requestAuthzPrincipal(ctx)
	if err != nil || !principal.ProviderWork || mode != "auto" {
		return nil
	}
	return errStatus(http.StatusForbidden, "a provider's work session cannot set up a secret sync that runs by itself, "+
		"because it would go on working after the session ends; choose the manual mode or ask one of the customer's administrators")
}

// providerWorkRefusalFor is what a work session is told when it calls this operation, or ""
// when it may.
func providerWorkRefusalFor(rt route) string {
	if what, ok := providerWorkOutlives[rt.opID]; ok {
		return "a provider's work session cannot set up " + what + ", because it would go on working after the session ends; " +
			"ask one of the customer's administrators"
	}
	// An investigation into an organization's privileged access is its own.
	if strings.HasPrefix(rt.path, pamCasesPath) {
		return "a provider's work session cannot change a customer's cases of privileged access; ask one of the customer's administrators"
	}
	_, listed := hostTokenRouteRefusals[rt.opID]
	_, guarded := hostTokenGuarded[rt.opID]
	// An enrollment token of a work session ends with the session, one of the host does not.
	listed = listed && rt.opID != "createEnrollmentToken"
	if rt.approval || listed || guarded || slices.Contains(providerWorkRefusedPermissions, rt.perm) {
		return providerWorkRefusal
	}
	return ""
}

// providerWorkRoute applies the two rules of a work session to a mutation: what stays with the
// customer is refused, and everything else that the session changes is recorded.
func (a *API) providerWorkRoute(rt route, next http.HandlerFunc) http.HandlerFunc {
	refusal := providerWorkRefusalFor(rt)
	preview := strings.Contains(strings.ToLower(rt.opID), "preview")
	return func(w http.ResponseWriter, r *http.Request) {
		principal, err := requestAuthzPrincipal(r.Context())
		if err != nil || !principal.ProviderWork {
			next(w, r)
			return
		}
		if refusal != "" {
			a.writeError(w, errStatus(http.StatusForbidden, refusal))
			return
		}
		a.listProviderWorkChange(w, r, principal, rt.summary, preview, next)
	}
}

// listProviderWorkChange runs a change made in a work session and, when it succeeded, lists it
// with the session.
func (a *API) listProviderWorkChange(w http.ResponseWriter, r *http.Request, principal authz.Principal, action string, preview bool, next http.HandlerFunc) {
	r = r.WithContext(store.WithProviderWorkBound(r.Context(),
		store.ProviderWorkBound{ID: principal.ProviderWorkID, Until: principal.ProviderWorkEnds}))
	answered := &statusWriter{ResponseWriter: w, status: http.StatusOK}
	next(answered, r)
	if preview || answered.status >= http.StatusMultipleChoices || a.orch == nil {
		return
	}
	change := projections.ProviderWorkChanged{ID: principal.ProviderWorkID, At: time.Now().UTC().Truncate(time.Microsecond),
		Action: action, Path: r.URL.Path}
	if err := a.orch.RecordProviderWorkAction(context.WithoutCancel(r.Context()), principal.TenantID, change); err != nil {
		slog.Error("api: a change made in a provider's work session was not listed with the session",
			slog.String("work", principal.ProviderWorkID), slog.String("path", r.URL.Path), slog.Any("error", err))
	}
}

// statusWriter keeps the status that a handler answered with.
type statusWriter struct {
	http.ResponseWriter
	status int
}

// Unwrap lets a handler reach the writer beneath, to flush or to set a deadline.
func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// WriteHeader keeps the status and passes it on.
func (w *statusWriter) WriteHeader(status int) {
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}
