// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	googleuuid "github.com/google/uuid"

	"trstctl.com/trstctl/internal/store"
)

const (
	ACMEARIPublicationServed    = "served"
	ACMEARIPublicationNotServed = "not_served"

	ACMEARISchedulerEnabled  = "enabled"
	ACMEARISchedulerDisabled = "disabled"

	ACMEARICertificatePublished             = "published"
	ACMEARICertificateNotPublished          = "not_published"
	ACMEARICertificateIdentifierUnavailable = "identifier_unavailable"

	ACMEARIRunPending       = "pending"
	ACMEARIRunRunning       = "running"
	ACMEARIRunSucceeded     = "succeeded"
	ACMEARIRunFailed        = "failed"
	ACMEARIRunNotApplicable = "not_applicable"

	ACMEARISourceARI              = "ari"
	ACMEARISourceFixedThreshold   = "fixed_threshold"
	ACMEARISourceManual           = "manual"
	ACMEARISourceNone             = "none"
	ACMEARISourceUnknownScheduler = "unknown_scheduler"

	ACMEARIWindowServedACME    = "served_acme"
	ACMEARIWindowUpstreamCA    = "upstream_ca"
	ACMEARIWindowLocalEstimate = "local_estimate"
	ACMEARIWindowNone          = "none"

	ACMEARIUpstreamNotRequested = "not_requested"
	ACMEARIUpstreamQueued       = "queued"
	ACMEARIUpstreamReady        = "ready"
	ACMEARIUpstreamError        = "error"
	ACMEARIUpstreamUnavailable  = "unavailable"

	ACMEARIProvenanceAuthenticatedIssuer = "authenticated_issuer"
	ACMEARIProvenanceIssuerKeyID         = "issuer_key_id"
)

// ACMEARIPostureProvider is the narrow server-owned seam for the ARI operator
// view. The provider sees the authenticated tenant and reads through PostgreSQL
// RLS; the API never receives certificate bytes, fingerprints, tenant ids, or
// rotation reasons.
type ACMEARIPostureProvider func(
	ctx context.Context,
	tenantID, afterID string,
	limit int,
	at time.Time,
) (ACMEARIPosture, string, error)

// WithACMEARIPosture wires the assembled ACME publisher and lifecycle scheduler
// into the always-registered read route. The function is evaluated at request
// time because API construction intentionally precedes protocol construction.
func WithACMEARIPosture(provider ACMEARIPostureProvider) Option {
	return func(c *config) { c.acmeARIPosture = provider }
}

// ACMEARIRefresher queues a read of one certificate's renewal window from its
// CA now.
type ACMEARIRefresher func(ctx context.Context, tenantID, certificateID, requestKey string) error

// ErrACMEARIUnavailable means the certificate's CA offers no renewal window
// that could be asked for.
var ErrACMEARIUnavailable = errors.New("this certificate's CA offers no renewal information to ask for")

// WithACMEARIRefresher wires the "ask the CA now" action.
func WithACMEARIRefresher(refresh ACMEARIRefresher) Option {
	return func(c *config) { c.acmeARIRefresh = refresh }
}

// ACMEARIRefresh names the certificate whose read was queued.
type ACMEARIRefresh struct {
	CertificateID string `json:"certificate_id"`
}

//trstctl:mutation
func (a *API) refreshACMEARI(w http.ResponseWriter, r *http.Request) {
	certificateID := strings.TrimSpace(r.PathValue("id"))
	key := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, key, func(ctx context.Context, tenantID string) (int, any, error) {
		if a.acmeARIRefresh == nil {
			return 0, nil, errStatus(http.StatusServiceUnavailable, "ACME ARI is not assembled")
		}
		if _, err := googleuuid.Parse(certificateID); err != nil {
			return 0, nil, errStatus(http.StatusBadRequest, "certificate id must be a UUID")
		}
		err := a.acmeARIRefresh(ctx, tenantID, certificateID, key)
		if errors.Is(err, ErrACMEARIUnavailable) {
			return 0, nil, errWithStatus(http.StatusConflict, err)
		}
		if store.IsNotFound(err) {
			return 0, nil, errStatus(http.StatusNotFound, "no certificate with that id")
		}
		if err != nil {
			return 0, nil, err
		}
		return http.StatusAccepted, ACMEARIRefresh{CertificateID: certificateID}, nil
	})
}

type ACMEARIWindow struct {
	Start time.Time `json:"start"`
	End   time.Time `json:"end"`
}

type ACMEARIPostureSummary struct {
	AffectedCertificates int `json:"affected_certificates"`
	Published            int `json:"published"`
	SchedulerPending     int `json:"scheduler_pending"`
	SchedulerConsumed    int `json:"scheduler_consumed"`
	SchedulerFailed      int `json:"scheduler_failed"`
}

type ACMEARICertificatePosture struct {
	CertificateID       string         `json:"certificate_id"`
	IdentityID          string         `json:"identity_id,omitempty"`
	IdentityName        string         `json:"identity_name,omitempty"`
	ARICertificateID    string         `json:"ari_certificate_id,omitempty"`
	CertificateStatus   string         `json:"certificate_status"`
	PublicationStatus   string         `json:"publication_status"`
	SuggestedWindow     *ACMEARIWindow `json:"suggested_window,omitempty"`
	WindowSource        string         `json:"window_source"`
	UpstreamAuthorityID string         `json:"upstream_authority_id,omitempty"`
	// UpstreamProvenance says how the leaf was tied to the upstream authority:
	// an authenticated issuance fact, or an operator-declared issuer key id on
	// a discovered leaf (A51).
	UpstreamProvenance string     `json:"upstream_provenance,omitempty"`
	UpstreamStatus     string     `json:"upstream_status,omitempty"`
	UpstreamErrorClass string     `json:"upstream_error_class,omitempty"`
	UpstreamFetchedAt  *time.Time `json:"upstream_fetched_at,omitempty"`
	UpstreamNextPollAt *time.Time `json:"upstream_next_poll_at,omitempty"`
	// UpstreamExplanationURL is the CA's own page about the window.
	UpstreamExplanationURL string     `json:"upstream_explanation_url,omitempty"`
	SchedulerStatus        string     `json:"scheduler_status"`
	SchedulerConsumed      bool       `json:"scheduler_consumed"`
	SchedulerSource        string     `json:"scheduler_source"`
	RotationRunID          string     `json:"rotation_run_id,omitempty"`
	ConsumedAt             *time.Time `json:"consumed_at,omitempty"`
}

// ACMEARIPosture separates three facts that must not be conflated:
// whether the read model is assembled, whether renewalInfo is actually mounted
// for this tenant, and whether lifecycle scheduling is enabled.
type ACMEARIPosture struct {
	Served              bool                        `json:"served"`
	GeneratedAt         time.Time                   `json:"generated_at"`
	PublicationStatus   string                      `json:"publication_status"`
	PublicationEndpoint string                      `json:"publication_endpoint"`
	SchedulerStatus     string                      `json:"scheduler_status"`
	Summary             ACMEARIPostureSummary       `json:"summary"`
	Items               []ACMEARICertificatePosture `json:"items"`
	NextCursor          string                      `json:"next_cursor,omitempty"`
}

func (a *API) getACMEARIPosture(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	if a.acmeARIPosture == nil {
		a.writeError(w, errStatus(http.StatusServiceUnavailable, "ACME ARI posture is not assembled"))
		return
	}
	limit, after, err := a.pageParams(r)
	if err != nil {
		a.writeError(w, errStatusFrom(http.StatusBadRequest, err))
		return
	}
	posture, nextID, err := a.acmeARIPosture(r.Context(), tenantID, after, limit, time.Now().UTC())
	if err != nil {
		a.writeError(w, err)
		return
	}
	if posture.Items == nil {
		posture.Items = []ACMEARICertificatePosture{}
	}
	if nextID != "" {
		posture.NextCursor = encodeCursor(nextID)
	}
	a.writeJSON(w, http.StatusOK, posture)
}
