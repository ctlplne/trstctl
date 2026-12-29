// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"trstctl.com/trstctl/internal/api/problem"
	"trstctl.com/trstctl/internal/audit"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/inputtext"
	"trstctl.com/trstctl/internal/issuancerequest"
	"trstctl.com/trstctl/internal/mcpserver"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/rca"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/tenancy"
	"trstctl.com/trstctl/internal/tenantseal"
	"trstctl.com/trstctl/internal/usage"
)

// writeError maps an error to a problem+json response.
func (a *API) writeError(w http.ResponseWriter, err error) {
	var ae *apiError
	var profileNotActive *orchestrator.ProfileNotActiveError
	var alreadyGranted *orchestrator.ApprovalAlreadyGrantedError
	var nameHeld *store.TenantNameHeldError
	var scopeHeld *store.RoutingScopeHeldError
	var stopped *tenancy.Stopped
	var undecidedPlace *orchestrator.PlaceUndecidedError
	switch {
	case errors.Is(err, orchestrator.ErrDecisionRequired):
		a.writeProblem(w, problem.New(http.StatusForbidden, orchestrator.ErrDecisionRequired.Error()).WithExtension("code", "approval_required"))
	case errors.Is(err, orchestrator.ErrOrderedRolloutOnly):
		a.writeProblem(w, problem.New(http.StatusConflict, orchestrator.ErrOrderedRolloutOnly.Error()).WithExtension("code", "ordered_rollout"))
	case errors.As(err, &stopped):
		a.writeProblem(w, problem.New(http.StatusServiceUnavailable, stopped.Error()).
			WithExtension("code", tenancy.StoppedProblemCode))
	case errors.Is(err, context.Canceled):
		// The caller went away while a bounded datastore read was running (for
		// example, a browser navigated to another workspace). That is not a
		// server failure. Use the established 499 code so access logs and SLOs do
		// not turn a harmless client cancellation into a misleading 500.
		a.writeProblem(w, problem.New(499, "request canceled by client").WithTitle("Client Closed Request"))
	case errors.Is(err, rca.ErrAuditUnavailable), errors.Is(err, mcpserver.ErrAuditUnavailable):
		w.Header().Set("Retry-After", "1")
		a.writeProblem(w, problem.New(http.StatusServiceUnavailable, "evidence audit is unavailable; retry the request"))
	case crypto.RefusedSubjectKey(err):
		// A weak or recorded-compromised subject key is the request's fault
		// and names its check (owner decision, batch 11).
		a.writeProblem(w, problem.New(http.StatusUnprocessableEntity, crypto.SubjectKeyRefusalDetail(err)).
			WithExtension("code", "subject_key_refused"))
	case errors.Is(err, store.ErrPAMCatalogInUse):
		w.Header().Set("Retry-After", "1")
		a.writeProblem(w, problem.New(http.StatusServiceUnavailable,
			"Another operation is using this tenant's privileged access configuration. Retry with the same Idempotency-Key.").
			WithExtension("code", "pam_catalog_busy"))
	case store.IsBusy(err):
		// A busy datastore answers as retryable even under a handler's own
		// status: wrapping it as 400 told the caller to change a request that
		// was fine (the restore rehearsal's owner create, CI 41548425634).
		writeDatastoreBusy(a, w)
	case store.IsUnavailable(err):
		writeDatastoreUnavailable(a, w)
	case errors.As(err, &undecidedPlace):
		// The caller may be unable to read the identities bound to this destination.
		a.writeProblem(w, problem.New(http.StatusConflict, "A second person must approve this destination change. Request approval on the Connectors page before retrying.").WithExtension("code", "place_needs_approval"))
	case errors.Is(err, crypto.ErrSignerUnavailable):
		// No signature came back; the request is retryable once trstctl-signer
		// answers again. The control plane restarts a child signer itself.
		w.Header().Set("Retry-After", "5")
		a.writeProblem(w, problem.New(http.StatusServiceUnavailable,
			"the signer is unreachable; check that trstctl-signer is running, then retry the request").
			WithExtension("code", "signer_unavailable"))
	case errors.Is(err, store.ErrRestoreInProgress):
		// No event is taken while a restore writes the history. The request gave
		// up at once instead of waiting for the end of the restore.
		w.Header().Set("Retry-After", "5")
		a.writeProblem(w, problem.New(http.StatusServiceUnavailable,
			"a full restore is in progress on this deployment; nothing was changed, repeat the request after it has ended").
			WithExtension("code", "restore_in_progress"))
	case errors.Is(err, store.ErrPrivacyHistoryOperationActive):
		// A history rewrite (a subject erasure, in any tenant) holds the
		// event log. The request gave up its worker instead of waiting it out.
		w.Header().Set("Retry-After", "5")
		a.writeProblem(w, problem.New(http.StatusServiceUnavailable,
			"an event history rewrite is in progress; retry the same request shortly").
			WithExtension("code", "history_rewrite_in_progress"))
	case errors.Is(err, errPrivacyErasureBusy):
		w.Header().Set("Retry-After", "5")
		a.writeProblem(w, problem.New(http.StatusTooManyRequests,
			"a subject erasure is already running or waiting; retry after it completes").
			WithExtension("code", "erasure_in_progress"))
	case store.IsApplicationSecretRewrapBusy(err):
		w.Header().Set("Retry-After", "1")
		a.writeProblem(w, problem.New(http.StatusServiceUnavailable,
			"credential key rewrap is in progress; retry the same request after it completes").
			WithExtension("code", "rewrap_in_progress"))
	case errors.Is(err, events.ErrTenantIndexBehind):
		// The tenant event index catches up a bounded slice per request, so
		// after a burst of appends a history read can find them behind. Each
		// retry advances them; this is retryable, not a server fault (C0312).
		w.Header().Set("Retry-After", "1")
		a.writeProblem(w, problem.New(http.StatusServiceUnavailable,
			"the event history index is catching up; retry the request (a change with the same Idempotency-Key)").
			WithExtension("code", "history_index_catching_up"))
	case errors.Is(err, audit.ErrHistoryTooLong):
		a.writeProblem(w, problem.New(http.StatusServiceUnavailable, strings.TrimPrefix(err.Error(), "audit: ")).
			WithExtension("code", "change_history_too_long"))
	case errors.As(err, &alreadyGranted):
		a.writeProblem(w, problem.New(http.StatusConflict, alreadyGranted.Error()).
			WithExtension("code", orchestrator.ApprovalAlreadyGrantedCode).
			WithExtension("approval_request_id", alreadyGranted.RequestID).
			WithExtension("approval_status", string(ApprovalDispositionApproved)))
	case errors.As(err, &ae):
		p := problem.New(ae.status, ae.detail)
		if secs, ok := ae.ext["retry_after_seconds"].(int); ok && secs > 0 {
			// C0355: a bounded-capacity refusal tells the caller when to retry.
			w.Header().Set("Retry-After", strconv.Itoa(secs))
		}
		for k, v := range ae.ext {
			p = p.WithExtension(k, v)
		}
		a.writeProblem(w, p)
	case asProblem(err) != nil:
		// A seam that returns a ready problem as its error (for example
		// secretsDisabledProblem) is answered as that problem, not as a 500.
		a.writeProblem(w, asProblem(err))
	case errors.Is(err, inputtext.ErrNUL), errors.Is(err, inputtext.ErrInvalidUTF8):
		// A producer that bypasses the shared request decoder still receives a
		// client refusal when the final event-log admission rejects unsafe text.
		a.writeProblem(w, problem.New(http.StatusBadRequest, "request contains unsafe text"))
	case errors.Is(err, events.ErrEventPayloadTooLarge), errors.Is(err, events.ErrEventWireTooLarge),
		errors.Is(err, store.ErrMemberCommandPayloadTooLarge):
		a.writeProblem(w, problem.New(http.StatusRequestEntityTooLarge,
			"event is too large for the configured broker; reduce the request size"))
	case a.writeExternalCAHeldError(w, err):
	case a.writeExternalCAError(w, err):
	case a.writeCAHierarchyError(w, err):
	case a.writeEdgeDelegationError(w, err):
	case a.writeAttestedIssuanceError(w, err):
	case a.writeBrokerError(w, err):
	case a.writeEphemeralError(w, err):
	case a.writePAMError(w, err):
	case a.writeSSHWorkflowError(w, err):
	case writeTenantCryptoError(a, w, err):
	case a.writeBackpressureError(w, err):
	case errors.Is(err, store.ErrHostDeliveryUnsettled):
		w.Header().Set("Retry-After", "1")
		a.writeProblem(w, problem.New(http.StatusServiceUnavailable, store.ErrHostDeliveryUnsettled.Error()))
	case errors.Is(err, store.ErrResourceAdmissionBusy):
		w.Header().Set("Retry-After", "1")
		a.writeProblem(w, problem.New(http.StatusServiceUnavailable, "resource creation is in progress; retry the same request"))
	case errors.Is(err, events.ErrStorageFull):
		// Retrying cannot help, so there is no Retry-After. The operator's log keeps the
		// NATS server's own words.
		a.logInternalError(w, err)
		a.writeProblem(w, problem.New(http.StatusServiceUnavailable,
			"the event log's storage is full, so nothing can be changed; an operator must give it more room").
			WithExtension("code", "event_log_full"))
	case errors.Is(err, events.ErrAppendPositionChanged):
		// The event log kept advancing past the change's fence through every
		// bounded retry. Nothing was recorded; the caller retries.
		w.Header().Set("Retry-After", "1")
		a.writeProblem(w, problem.New(http.StatusServiceUnavailable,
			"the event log advanced while this change was being recorded; retry the request (a change with the same Idempotency-Key)").
			WithExtension("code", "event_log_contended"))
	case errors.As(err, &nameHeld), errors.As(err, &scopeHeld):
		// LS-1: a name another of the tenant's objects holds, or a routing
		// scope another of its policies routes, is refused before anything
		// is appended.
		code, detail := "name_held", ""
		if nameHeld != nil {
			detail = nameHeld.Error()
		} else {
			code, detail = "scope_held", scopeHeld.Error()
		}
		a.writeProblem(w, problem.New(http.StatusConflict, detail).WithExtension("code", code))
	case errors.Is(err, store.ErrTenantMemberOffboarded):
		a.writeProblem(w, problem.New(http.StatusConflict, "member is offboarded or offboarding; explicitly reactivate the member before granting access"))
	case errors.Is(err, usage.ErrQuotaExhausted):
		a.writeProblem(w, problem.New(http.StatusTooManyRequests, err.Error()))
	case errors.Is(err, usage.ErrQuotaUnavailable):
		w.Header().Set("Retry-After", "1")
		a.writeProblem(w, problem.New(http.StatusServiceUnavailable, "quota authority is unavailable; retry the same request"))
	case errors.As(err, &profileNotActive):
		a.writeProblem(w, problem.New(http.StatusUnprocessableEntity, profileNotActive.Error()))
	case store.IsNotFound(err):
		a.writeProblem(w, problem.New(http.StatusNotFound, "resource not found"))
	case notFoundSentinelMatches(err):
		sentinel, _ := notFoundSentinel(err)
		a.writeProblem(w, problem.New(http.StatusNotFound, notFoundDetail(sentinel, err)))
	case invalidInputMatches(err):
		detail, _ := invalidInputDetail(err)
		a.writeProblem(w, problem.New(http.StatusBadRequest, detail).WithExtension("code", "invalid_input"))
	case isForeignKeyViolation(err):
		a.writeProblem(w, problem.New(http.StatusConflict,
			"this change conflicts with records that still reference it, or that it must reference; remove or reassign the related records first").
			WithExtension("code", "referenced_records"))
	case errors.Is(err, orchestrator.ErrRenewalWorkPending):
		a.writeProblem(w, problem.New(http.StatusConflict, err.Error()))
	case errors.Is(err, orchestrator.ErrControlPlaneKeygenOff):
		// The tenant's own setting refuses it; the message names every
		// replacement (owner decision 2026-10-24).
		a.writeProblem(w, problem.New(http.StatusConflict, err.Error()).
			WithExtension("code", "control_plane_keygen_off"))
	case errors.Is(err, orchestrator.ErrIssuanceProfileRefused):
		// The certificate profile the mint would apply refuses the request; the
		// message names the profile, its version and the refusal.
		a.writeProblem(w, problem.New(http.StatusConflict, err.Error()).
			WithExtension("code", "profile_refused"))
	case errors.Is(err, ErrUnassignedTenantNames):
		a.writeProblem(w, problem.New(http.StatusConflict, err.Error()).
			WithExtension("code", "tenant_names_unassigned"))
	case errors.Is(err, orchestrator.ErrBuiltInCANamesRefused):
		// Only the deployment operator can assign names, so the message names
		// the setting and the other ways to a certificate.
		a.writeProblem(w, problem.New(http.StatusConflict, err.Error()).
			WithExtension("code", "builtin_ca_names_refused"))
	case errors.Is(err, orchestrator.ErrKeyCompromiseEffectNotRetryable):
		a.writeProblem(w, problem.New(http.StatusConflict, err.Error()))
	case errors.Is(err, orchestrator.ErrDiscoverySourceIdentityConflict):
		a.writeProblem(w, problem.New(http.StatusConflict, "discovery source name or ID belongs to a different source kind or owner"))
	case errors.Is(err, orchestrator.ErrDiscoveryScheduleIdentityConflict):
		a.writeProblem(w, problem.New(http.StatusConflict, "discovery schedule name or ID is already bound"))
	case errors.Is(err, orchestrator.ErrDiscoveryScheduleInactive):
		a.writeProblem(w, problem.New(http.StatusConflict, "discovery schedule is paused or retired"))
	case errors.Is(err, issuancerequest.ErrStateConflict):
		// A second approval of an approved request was a 500.
		a.writeProblem(w, problem.New(http.StatusConflict, err.Error()).WithExtension("code", "issuance_request_state"))
	case errors.Is(err, orchestrator.ErrInvalidTransition):
		p := problem.New(http.StatusConflict, err.Error())
		var te *orchestrator.TransitionError
		if errors.As(err, &te) {
			p = p.WithExtension("from", string(te.From)).WithExtension("to", string(te.To))
		}
		a.writeProblem(w, p)
	default:
		a.logInternalError(w, err) // the client sees "internal error"; the operator sees why, redacted (DP2-059)
		a.writeProblem(w, problem.New(http.StatusInternalServerError, "internal error"))
	}
}

// asProblem returns the ready problem err is or wraps, if any.
func asProblem(err error) *problem.Problem {
	var p *problem.Problem
	if errors.As(err, &p) {
		return p
	}
	return nil
}

func writeTenantCryptoError(a *API, w http.ResponseWriter, err error) bool {
	status, ok := tenantseal.StatusOf(err)
	if !ok {
		return false
	}
	a.writeProblem(w, problem.New(http.StatusLocked, "tenant cryptographic access is unavailable").
		WithExtension("tenant_key_domain_status", string(status)))
	return true
}

func (a *API) writeProblem(w http.ResponseWriter, p *problem.Problem) {
	if _, vault := w.(vaultErrorShape); vault {
		writeVaultError(w, p.Status, p.Detail)
		return
	}
	if localizeProblemResponse(w, p) {
		w.Header().Set("Content-Language", problemLocaleFromWriter(w))
		addVaryHeader(w.Header(), "Accept-Language")
	}
	_ = p.Write(w)
}

func problemUnauthorized() *problem.Problem {
	return problem.New(http.StatusUnauthorized, "missing or invalid tenant")
}

func (a *API) writeJSON(w http.ResponseWriter, status int, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		a.writeProblem(w, problem.New(http.StatusInternalServerError, "failed to encode response"))
		return
	}
	defer secret.Wipe(b)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

func (a *API) notFound(w http.ResponseWriter, r *http.Request) {
	if feature, absent := a.absentPaidFeature(r.URL.Path); absent {
		a.writeProblem(w, paidFeatureRefusal(feature))
		return
	}
	a.noSuchResource(w)
}

func (a *API) noSuchResource(w http.ResponseWriter) {
	a.writeProblem(w, problem.New(http.StatusNotFound, "no such resource"))
}

// routeNotAttached answers a route whose service is not attached in this build
// or license tier. The route is hidden on purpose, so a deployment without the
// service does not expose a dormant mutating route: the status stays 404, and a
// caller who is signed in and holds the route's permission is told which service
// or license is missing. Anyone else gets the same bare "no such resource" as
// any unknown path, so the route's existence is not disclosed.
func (a *API) routeNotAttached(r route) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		principal, err := a.principal(req)
		if err != nil || r.perm == "" || !principal.Can(r.perm, authz.Scope{TenantID: principal.TenantID}) {
			a.noSuchResource(w)
			return
		}
		detail := "this operation's service is not attached in this deployment"
		if ok, why := a.runtimeRouteAvailability(r, principal.TenantID); !ok && why != "" {
			detail = why
		}
		if feature, absent := a.absentPaidFeature(req.URL.Path); absent {
			detail += " " + needsLicense(feature)
		}
		a.writeProblem(w, problem.New(http.StatusNotFound, detail).WithExtension("code", "service_not_attached"))
	}
}

// writeDatastoreBusy answers a bounded-latency datastore failure (pool
// saturation or a server-side statement deadline) with a structured 503, so
// the caller retries rather than hanging or reading a 500 (OPS-TIMEOUTS-001).
// writeDatastoreUnavailable answers while the datastore cannot be reached or
// is restarting: retryable, and never the caller's fault.
func writeDatastoreUnavailable(a *API, w http.ResponseWriter) {
	w.Header().Set("Retry-After", "5")
	a.writeProblem(w, problem.New(http.StatusServiceUnavailable, "the datastore is unavailable or restarting; retry the request").
		WithExtension("code", "datastore_unavailable"))
}

func writeDatastoreBusy(a *API, w http.ResponseWriter) {
	w.Header().Set("Retry-After", "1")
	a.writeProblem(w, problem.New(http.StatusServiceUnavailable, "datastore is busy; the request was bounded by its acquire/statement deadline — retry"))
}

func errWithStatus(status int, err error) *apiError {
	var ae *apiError
	if errors.As(err, &ae) {
		return ae
	}
	out := errStatus(status, err.Error())
	out.cause = err
	return out
}
