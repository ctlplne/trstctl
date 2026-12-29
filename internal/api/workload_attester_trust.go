// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"time"

	googleuuid "github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/githubidentity"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

type workloadAttesterTrustSourceRequest struct {
	Name                string          `json:"name"`
	Method              string          `json:"method"`
	Issuer              string          `json:"issuer,omitempty"`
	Audience            string          `json:"audience,omitempty"`
	JWKS                json.RawMessage `json:"jwks,omitempty"`
	RootCertsPEM        []string        `json:"root_certs_pem,omitempty"`
	ExpectedNonceBase64 string          `json:"expected_nonce_base64,omitempty"`
	Enabled             *bool           `json:"enabled,omitempty"`
	// A self-authenticating source needs an immutable pin before its proof can
	// serve as the tenant's attested-issuance bearer credential.
	SelfAuthenticating   bool                  `json:"self_authenticating,omitempty"`
	AllowedOwners        []string              `json:"allowed_owners,omitempty"`
	AllowedOwnerIDs      githubidentity.PinIDs `json:"allowed_owner_ids,omitempty"`
	AllowedRepositoryIDs githubidentity.PinIDs `json:"allowed_repository_ids,omitempty"`
	// AllowedAccounts binds a cloud source to the tenant's own AWS accounts,
	// Google Cloud projects or Azure subscriptions.
	AllowedAccounts []string `json:"allowed_accounts,omitempty"`
	// AllowedNamespaces optionally limits a k8s_sat source to these namespaces.
	AllowedNamespaces []string `json:"allowed_namespaces,omitempty"`
	// AllowedServiceAccounts optionally limits a k8s_sat source to these
	// service accounts, each as namespace/name.
	AllowedServiceAccounts []string `json:"allowed_service_accounts,omitempty"`
	// MaxAgeSeconds bounds how old an aws_iid or azure_imds document may be
	// (M0037). Zero or absent means no limit.
	MaxAgeSeconds int `json:"max_age_seconds,omitempty"`
}

type workloadAttesterTrustSourceRotateRequest struct {
	Issuer              string          `json:"issuer,omitempty"`
	Audience            string          `json:"audience,omitempty"`
	JWKS                json.RawMessage `json:"jwks,omitempty"`
	RootCertsPEM        []string        `json:"root_certs_pem,omitempty"`
	ExpectedNonceBase64 string          `json:"expected_nonce_base64,omitempty"`
	Reason              string          `json:"reason,omitempty"`
}

type workloadAttesterTrustSourceRevokeRequest struct {
	Reason string `json:"reason,omitempty"`
}

type workloadAttesterTrustSourceResponse struct {
	ID                     string          `json:"id"`
	TenantID               string          `json:"tenant_id"`
	Name                   string          `json:"name"`
	Method                 string          `json:"method"`
	Issuer                 string          `json:"issuer,omitempty"`
	Audience               string          `json:"audience,omitempty"`
	JWKS                   json.RawMessage `json:"jwks"`
	RootCertsPEM           []string        `json:"root_certs_pem"`
	ExpectedNonceBase64    string          `json:"expected_nonce_base64,omitempty"`
	SelfAuthenticating     bool            `json:"self_authenticating"`
	AllowedOwners          []string        `json:"allowed_owners"`
	AllowedOwnerIDs        []string        `json:"allowed_owner_ids"`
	AllowedRepositoryIDs   []string        `json:"allowed_repository_ids"`
	ImmutablePinRequired   bool            `json:"immutable_pin_required"`
	AllowedAccounts        []string        `json:"allowed_accounts"`
	AccountBindingRequired bool            `json:"account_binding_required"`
	AllowedNamespaces      []string        `json:"allowed_namespaces"`
	AllowedServiceAccounts []string        `json:"allowed_service_accounts"`
	MaxAgeSeconds          int             `json:"max_age_seconds"`
	Enabled                bool            `json:"enabled"`
	ConfiguredEnabled      bool            `json:"configured_enabled"`
	AuthorityPending       bool            `json:"authority_pending"`
	AdminReviewRequired    bool            `json:"admin_review_required"`
	RevokedAt              string          `json:"revoked_at,omitempty"`
	RevokedReason          string          `json:"revoked_reason,omitempty"`
	RotationVersion        int             `json:"rotation_version"`
	LastRotatedAt          string          `json:"last_rotated_at,omitempty"`
	CreatedAt              string          `json:"created_at"`
	UpdatedAt              string          `json:"updated_at"`
}

type workloadAttesterTrustSourceListResponse struct {
	Items []workloadAttesterTrustSourceResponse `json:"items"`
}

type workloadAttesterTrustSourceRotatedResponse struct {
	TrustSource workloadAttesterTrustSourceResponse `json:"trust_source"`
}

type workloadAttesterTrustSourceRevokedResponse struct {
	TrustSource workloadAttesterTrustSourceResponse `json:"trust_source"`
}

func workloadAttesterTrustRequestBinding(r *http.Request) (string, []byte, error) {
	principal, err := requestPrincipalSubject(r.Context())
	if err != nil {
		return "", nil, err
	}
	return mutationRequestBinding(r, principal)
}

// A projected receipt is the answer after an HTTP result was lost. Reading it
// before the current source lets a deleted source return its original 204 and
// lets an old rotation return its original snapshot after a newer rotation.
func (a *API) replayWorkloadAttesterTrustSource(ctx context.Context, tenantID, sourceID, key,
	requestBinding, eventType string) (store.WorkloadAttesterTrustSource, bool, error) {
	var zero store.WorkloadAttesterTrustSource
	if a.store == nil || a.log == nil {
		return zero, false, errStatus(http.StatusServiceUnavailable,
			"workload attester trust-source management is not configured")
	}
	tenantUUID, err := googleuuid.Parse(tenantID)
	if err != nil {
		return zero, false, errStatus(http.StatusUnauthorized, "missing or invalid tenant")
	}
	eventID := googleuuid.NewSHA1(tenantUUID,
		[]byte("trstctl:workload-attester-trust-command:"+key)).String()
	receipt, err := a.store.WorkloadAttesterTrustReceiptByEventID(ctx, tenantID, eventID)
	if errors.Is(err, pgx.ErrNoRows) {
		return zero, false, nil
	}
	if err != nil {
		return zero, false, err
	}
	if receipt.EventType != eventType || (sourceID != "" && receipt.SourceID != sourceID) ||
		!crypto.ConstantTimeEqual([]byte(receipt.RequestBinding), []byte(requestBinding)) {
		return zero, false, store.ErrIdempotencyConflict
	}
	if eventType == projections.EventWorkloadAttesterTrustSourceDeleted {
		if len(receipt.Snapshot) != 0 {
			return zero, false, errors.New("api: deleted attester trust receipt retained a source")
		}
		return zero, true, nil
	}
	if len(receipt.Snapshot) == 0 {
		return zero, false, errStatus(http.StatusGone,
			"the original trust-source result was erased under a privacy request; its source event was not repeated")
	}
	if err := json.Unmarshal(receipt.Snapshot, &zero); err != nil {
		return zero, false, err
	}
	// Receipts written before the upgrade lack the review flag. An unchanged
	// idempotency retry must not present that old result as usable authority.
	var snapshotFields map[string]json.RawMessage
	if err := json.Unmarshal(receipt.Snapshot, &snapshotFields); err != nil {
		return zero, false, err
	}
	if _, recorded := snapshotFields["AdminReviewRequired"]; !recorded {
		zero.AdminReviewRequired = true
	}
	if _, recorded := snapshotFields["ConfiguredEnabled"]; !recorded {
		zero.ConfiguredEnabled = zero.Enabled
	}
	if zero.AdminReviewRequired {
		zero.Enabled = false
	}
	if zero.TenantID != tenantID || zero.ID != receipt.SourceID {
		return store.WorkloadAttesterTrustSource{}, false, errors.New("api: attester trust receipt differs from source")
	}
	return zero, true, nil
}

//trstctl:mutation
func (a *API) createWorkloadAttesterTrustSource(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	requestBinding, body, err := workloadAttesterTrustRequestBinding(r)
	if err != nil {
		a.writeError(w, err)
		return
	}
	defer secret.Wipe(body)
	a.mutateDurableBound(w, r, idempotencyKey, requestBinding, func(ctx context.Context, tenantID string) (int, any, error) {
		if rec, replay, err := a.replayWorkloadAttesterTrustSource(ctx, tenantID, "", idempotencyKey,
			requestBinding, projections.EventWorkloadAttesterTrustSourceUpserted); err != nil {
			return 0, nil, err
		} else if replay {
			return http.StatusCreated, toWorkloadAttesterTrustSourceResponse(rec), nil
		}
		req, err := decodeWorkloadAttesterTrustSourceRequest(r)
		if err != nil {
			return 0, nil, err
		}
		tenantUUID, err := googleuuid.Parse(tenantID)
		if err != nil {
			return 0, nil, errStatus(http.StatusUnauthorized, "missing or invalid tenant")
		}
		// A logical name has one stable aggregate ID. This makes two concurrent
		// creates converge on one event-sourced aggregate even if both pass the
		// read-side availability check before either projection becomes visible.
		id := googleuuid.NewSHA1(tenantUUID,
			[]byte("trstctl:workload-attester-trust-source:"+strings.ToLower(req.Name))).String()
		if err := a.ensureWorkloadAttesterTrustSourceNameAvailable(ctx, tenantID, req.Name, ""); err != nil {
			return 0, nil, err
		}
		if err := a.emitWorkloadAttesterTrustSource(ctx, tenantID, id, idempotencyKey, requestBinding, req, 1, true); err != nil {
			return 0, nil, err
		}
		rec, err := a.store.GetWorkloadAttesterTrustSource(ctx, tenantID, id)
		if err != nil {
			if errors.Is(err, store.ErrWorkloadAttesterTrustSourceNotFound) {
				return 0, nil, workloadAttesterTrustSourceNameConflict(req.Name)
			}
			return 0, nil, err
		}
		return http.StatusCreated, toWorkloadAttesterTrustSourceResponse(rec), nil
	})
}

func (a *API) listWorkloadAttesterTrustSources(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	recs, err := a.store.ListWorkloadAttesterTrustSources(r.Context(), tenantID)
	if err != nil {
		a.writeWorkloadAttesterTrustSourceError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, workloadAttesterTrustSourceListResponse{Items: toWorkloadAttesterTrustSourceResponses(recs)})
}

func (a *API) getWorkloadAttesterTrustSource(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	rec, err := a.store.GetEffectiveWorkloadAttesterTrustSource(r.Context(), tenantID, r.PathValue("id"))
	if err != nil {
		a.writeWorkloadAttesterTrustSourceError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, toWorkloadAttesterTrustSourceResponse(rec))
}

//trstctl:mutation
func (a *API) updateWorkloadAttesterTrustSource(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	id := r.PathValue("id")
	requestBinding, body, err := workloadAttesterTrustRequestBinding(r)
	if err != nil {
		a.writeError(w, err)
		return
	}
	defer secret.Wipe(body)
	a.mutateDurableBound(w, r, idempotencyKey, requestBinding, func(ctx context.Context, tenantID string) (int, any, error) {
		if rec, replay, err := a.replayWorkloadAttesterTrustSource(ctx, tenantID, id, idempotencyKey,
			requestBinding, projections.EventWorkloadAttesterTrustSourceUpserted); err != nil {
			return 0, nil, err
		} else if replay {
			return http.StatusOK, toWorkloadAttesterTrustSourceResponse(rec), nil
		}
		existing, err := a.store.GetWorkloadAttesterTrustSource(ctx, tenantID, id)
		if err != nil {
			return 0, nil, err
		}
		req, err := decodeWorkloadAttesterTrustSourceRequest(r)
		if err != nil {
			return 0, nil, err
		}
		if err := a.ensureWorkloadAttesterTrustSourceNameAvailable(ctx, tenantID, req.Name, id); err != nil {
			return 0, nil, err
		}
		if err := a.emitWorkloadAttesterTrustSource(ctx, tenantID, id, idempotencyKey, requestBinding, req, existing.RotationVersion, false); err != nil {
			return 0, nil, err
		}
		rec, err := a.store.GetWorkloadAttesterTrustSource(ctx, tenantID, id)
		if err != nil {
			return 0, nil, err
		}
		if !strings.EqualFold(rec.Name, req.Name) {
			return 0, nil, workloadAttesterTrustSourceNameConflict(req.Name)
		}
		return http.StatusOK, toWorkloadAttesterTrustSourceResponse(rec), nil
	})
}

func (a *API) ensureWorkloadAttesterTrustSourceNameAvailable(ctx context.Context, tenantID, name, allowedID string) error {
	existing, err := a.store.GetWorkloadAttesterTrustSourceByName(ctx, tenantID, name)
	if errors.Is(err, store.ErrWorkloadAttesterTrustSourceNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if existing.ID == allowedID {
		return nil
	}
	return workloadAttesterTrustSourceNameConflict(name)
}

func workloadAttesterTrustSourceNameConflict(name string) error {
	return errStatus(http.StatusConflict,
		"A workload attester trust source named "+strings.TrimSpace(name)+" already exists for this tenant. Choose a different name or update the existing source.")
}

//trstctl:mutation
func (a *API) rotateWorkloadAttesterTrustSource(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	id := r.PathValue("id")
	requestBinding, body, err := workloadAttesterTrustRequestBinding(r)
	if err != nil {
		a.writeError(w, err)
		return
	}
	defer secret.Wipe(body)
	a.mutateDurableBound(w, r, idempotencyKey, requestBinding, func(ctx context.Context, tenantID string) (int, any, error) {
		if rec, replay, err := a.replayWorkloadAttesterTrustSource(ctx, tenantID, id, idempotencyKey,
			requestBinding, projections.EventWorkloadAttesterTrustSourceRotated); err != nil {
			return 0, nil, err
		} else if replay {
			return http.StatusOK, workloadAttesterTrustSourceRotatedResponse{TrustSource: toWorkloadAttesterTrustSourceResponse(rec)}, nil
		}
		existing, err := a.store.GetWorkloadAttesterTrustSource(ctx, tenantID, id)
		if err != nil {
			return 0, nil, err
		}
		req, err := decodeWorkloadAttesterTrustSourceRotateRequest(r, existing)
		if err != nil {
			return 0, nil, err
		}
		payload, err := json.Marshal(projections.WorkloadAttesterTrustSourceRotated{
			ID: id, Issuer: req.Issuer, Audience: req.Audience, JWKS: req.JWKS,
			RootCertsPEM: req.RootCertsPEM, ExpectedNonceBase64: req.ExpectedNonceBase64,
			RotationVersion: existing.RotationVersion + 1, Reason: req.Reason,
		})
		if err != nil {
			return 0, nil, err
		}
		if err := a.appendAndProjectWorkloadAttesterTrustSource(ctx, tenantID, id, idempotencyKey, requestBinding,
			projections.EventWorkloadAttesterTrustSourceRotated, payload, store.WorkloadAttesterTrustCommand{}); err != nil {
			return 0, nil, err
		}
		// C0093: a rotation starts the method's workloads afresh, so each
		// binds its static proof to the key it presents next.
		if _, err := a.store.ReleaseAttestedProofBindings(ctx, tenantID, existing.Method); err != nil {
			return 0, nil, err
		}
		rec, err := a.store.GetWorkloadAttesterTrustSource(ctx, tenantID, id)
		if err != nil {
			return 0, nil, err
		}
		return http.StatusOK, workloadAttesterTrustSourceRotatedResponse{TrustSource: toWorkloadAttesterTrustSourceResponse(rec)}, nil
	})
}

//trstctl:mutation
func (a *API) revokeWorkloadAttesterTrustSource(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	id := r.PathValue("id")
	requestBinding, body, err := workloadAttesterTrustRequestBinding(r)
	if err != nil {
		a.writeError(w, err)
		return
	}
	defer secret.Wipe(body)
	a.mutateDurableBound(w, r, idempotencyKey, requestBinding, func(ctx context.Context, tenantID string) (int, any, error) {
		if rec, replay, err := a.replayWorkloadAttesterTrustSource(ctx, tenantID, id, idempotencyKey,
			requestBinding, projections.EventWorkloadAttesterTrustSourceRevoked); err != nil {
			return 0, nil, err
		} else if replay {
			return http.StatusOK, workloadAttesterTrustSourceRevokedResponse{TrustSource: toWorkloadAttesterTrustSourceResponse(rec)}, nil
		}
		if _, err := a.store.GetWorkloadAttesterTrustSource(ctx, tenantID, id); err != nil {
			return 0, nil, err
		}
		var req workloadAttesterTrustSourceRevokeRequest
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		payload, err := json.Marshal(projections.WorkloadAttesterTrustSourceRevoked{
			ID: id, Reason: strings.TrimSpace(req.Reason),
		})
		if err != nil {
			return 0, nil, err
		}
		if err := a.appendAndProjectWorkloadAttesterTrustSource(ctx, tenantID, id, idempotencyKey, requestBinding,
			projections.EventWorkloadAttesterTrustSourceRevoked, payload, store.WorkloadAttesterTrustCommand{TargetDisabled: true}); err != nil {
			return 0, nil, err
		}
		rec, err := a.store.GetWorkloadAttesterTrustSource(ctx, tenantID, id)
		if err != nil {
			return 0, nil, err
		}
		return http.StatusOK, workloadAttesterTrustSourceRevokedResponse{TrustSource: toWorkloadAttesterTrustSourceResponse(rec)}, nil
	})
}

//trstctl:mutation
func (a *API) deleteWorkloadAttesterTrustSource(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	id := r.PathValue("id")
	requestBinding, body, err := workloadAttesterTrustRequestBinding(r)
	if err != nil {
		a.writeError(w, err)
		return
	}
	defer secret.Wipe(body)
	a.mutateDurableBound(w, r, idempotencyKey, requestBinding, func(ctx context.Context, tenantID string) (int, any, error) {
		if _, replay, err := a.replayWorkloadAttesterTrustSource(ctx, tenantID, id, idempotencyKey,
			requestBinding, projections.EventWorkloadAttesterTrustSourceDeleted); err != nil {
			return 0, nil, err
		} else if replay {
			return http.StatusNoContent, nil, nil
		}
		payload, err := json.Marshal(projections.WorkloadAttesterTrustSourceDeleted{ID: id})
		if err != nil {
			return 0, nil, err
		}
		err = a.store.WithTenantResourceCreation(ctx, tenantID, workloadAttesterTrustReferenceFence(id), func(work context.Context) error {
			if _, err := a.store.GetWorkloadAttesterTrustSource(work, tenantID, id); err != nil {
				return err
			}
			dependent, err := a.store.WorkloadAttesterTrustSourceHasSecretSyncDependents(work, tenantID, id)
			if err != nil {
				return err
			}
			if dependent {
				return errStatus(http.StatusConflict, "delete secret-sync workload identity sources that reference this trust source first")
			}
			return a.appendAndProjectWorkloadAttesterTrustSource(work, tenantID, id, idempotencyKey, requestBinding,
				projections.EventWorkloadAttesterTrustSourceDeleted, payload, store.WorkloadAttesterTrustCommand{TargetDisabled: true})
		})
		if errors.Is(err, store.ErrResourceAdmissionBusy) {
			return 0, nil, errStatus(http.StatusConflict, "trust source is being changed; retry the request")
		}
		if err != nil {
			return 0, nil, err
		}
		return http.StatusNoContent, nil, nil
	})
}

func workloadAttesterTrustReferenceFence(id string) string {
	return crypto.SHA256Hex([]byte("workload-attester-trust-reference\x00" + id))
}

func (a *API) emitWorkloadAttesterTrustSource(ctx context.Context, tenantID, id, idempotencyKey, requestBinding string, req workloadAttesterTrustSourceRequest, rotationVersion int, create bool) error {
	payload, err := json.Marshal(projections.WorkloadAttesterTrustSourceUpserted{
		ID: id, Name: req.Name, Method: req.Method, Issuer: req.Issuer, Audience: req.Audience,
		JWKS: req.JWKS, RootCertsPEM: req.RootCertsPEM, ExpectedNonceBase64: req.ExpectedNonceBase64,
		Enabled: *req.Enabled, IssuerAdminApproved: true, RotationVersion: rotationVersion,
		SelfAuthenticating: req.SelfAuthenticating, AllowedOwners: req.AllowedOwners,
		AllowedOwnerIDs: req.AllowedOwnerIDs, AllowedRepositoryIDs: req.AllowedRepositoryIDs,
		AllowedAccounts: req.AllowedAccounts, AllowedNamespaces: req.AllowedNamespaces,
		AllowedServiceAccounts: req.AllowedServiceAccounts,
		MaxAgeSeconds:          req.MaxAgeSeconds,
	})
	if err != nil {
		return err
	}
	return a.appendAndProjectWorkloadAttesterTrustSource(ctx, tenantID, id, idempotencyKey, requestBinding,
		projections.EventWorkloadAttesterTrustSourceUpserted, payload, store.WorkloadAttesterTrustCommand{
			TargetDisabled: !*req.Enabled,
			UpsertAdmission: store.WorkloadAttesterTrustUpsertAdmission{
				Create: create, PinsExplicit: req.AllowedOwnerIDs != nil && req.AllowedRepositoryIDs != nil,
			},
		})
}

func (a *API) appendAndProjectWorkloadAttesterTrustSource(ctx context.Context, tenantID, sourceID, idempotencyKey, requestBinding, eventType string, payload []byte, candidate store.WorkloadAttesterTrustCommand) error {
	if a.store == nil || a.log == nil {
		return errStatus(http.StatusServiceUnavailable, "workload attester trust-source management is not configured")
	}
	tenantUUID, err := googleuuid.Parse(tenantID)
	if err != nil {
		return errStatus(http.StatusUnauthorized, "missing or invalid tenant")
	}
	principal, err := requestPrincipalSubject(ctx)
	if err != nil {
		return err
	}
	if idempotencyKey == "" {
		return errStatus(http.StatusBadRequest, "Idempotency-Key header is required for mutations")
	}
	bindingMaterial, err := json.Marshal(struct {
		Domain, TenantID, SourceID, IdempotencyKey, EventType, Principal, PayloadSHA256 string
		TargetDisabled                                                                  bool
	}{"trstctl.workload-attester-trust-command.v1", tenantID, sourceID, idempotencyKey,
		eventType, principal, crypto.SHA256Hex(payload), candidate.TargetDisabled})
	if err != nil {
		return err
	}
	defer secret.Wipe(bindingMaterial)
	eventID := googleuuid.NewSHA1(tenantUUID, []byte("trstctl:workload-attester-trust-command:"+idempotencyKey)).String()
	schemaVersion := events.DefaultSchemaVersion
	if eventType == projections.EventWorkloadAttesterTrustSourceUpserted {
		schemaVersion = 2
	}
	wanted := events.Event{ID: eventID, Type: eventType, TenantID: tenantID,
		SchemaVersion: schemaVersion,
		Time:          time.Now().UTC().Truncate(time.Microsecond), Data: payload}
	if actor, ok := events.ActorFromContext(ctx); ok {
		wanted.Actor = &actor
	}
	candidate.SourceID = sourceID
	candidate.BindingSHA256 = crypto.SHA256Hex(bindingMaterial)
	candidate.RequestBinding = requestBinding
	candidate.Event = wanted
	command, err := a.store.ClaimWorkloadAttesterTrustCommand(ctx, candidate)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrPinnedTrustSourceExists):
			return errStatus(http.StatusConflict, "a pinned GitHub trust source already exists, update it explicitly")
		case errors.Is(err, store.ErrPinnedTrustReplacement):
			return errStatus(http.StatusConflict, "replacing pinned GitHub trust requires the github_oidc method and explicit allowed_owner_ids and allowed_repository_ids arrays")
		case errors.Is(err, store.ErrPinnedTrustIssuerRotation):
			return errStatus(http.StatusConflict, "update the trust source with explicit GitHub pins to change its issuer")
		}
		return err
	}
	ev, found, err := a.log.EventByID(ctx, eventID)
	if err != nil {
		return err
	}
	if !found {
		if command.Status != "pending" {
			return errors.New("api: completed attester trust command has no source event")
		}
		ev, err = a.log.Append(ctx, command.Event)
		if err != nil {
			return err
		}
	}
	if ev.ID != eventID || ev.TenantID != tenantID || ev.Type != eventType ||
		ev.SchemaVersion != command.Event.SchemaVersion || !ev.Time.Equal(command.Event.Time) ||
		(command.Status == "pending" && (!crypto.ConstantTimeEqual(ev.Data, command.Event.Data) ||
			!reflect.DeepEqual(ev.Actor, command.Event.Actor))) ||
		(command.Status == "completed" && ev.Sequence != command.Event.Sequence) {
		return store.ErrIdempotencyConflict
	}
	return projections.New(a.store).Apply(ctx, ev)
}

func decodeWorkloadAttesterTrustSourceRequest(r *http.Request) (workloadAttesterTrustSourceRequest, error) {
	var raw json.RawMessage
	if err := decodeJSON(r, &raw); err != nil {
		return workloadAttesterTrustSourceRequest{}, errWithStatus(http.StatusBadRequest, err)
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil || obj == nil {
		return workloadAttesterTrustSourceRequest{}, errStatus(http.StatusBadRequest, "request body must be a JSON object")
	}
	if containsInlineSecret(obj) {
		return workloadAttesterTrustSourceRequest{}, errStatus(http.StatusBadRequest, "workload attester trust sources accept public trust material and references, not inline secrets")
	}
	var req workloadAttesterTrustSourceRequest
	if err := decodeStrictRaw(r.Context(), raw, &req); err != nil {
		return workloadAttesterTrustSourceRequest{}, errStatus(http.StatusBadRequest, "invalid workload attester trust-source request: "+err.Error())
	}
	req.Name = strings.TrimSpace(req.Name)
	req.Method = strings.TrimSpace(req.Method)
	req.Issuer = strings.TrimSpace(req.Issuer)
	req.Audience = strings.TrimSpace(req.Audience)
	req.ExpectedNonceBase64 = strings.TrimSpace(req.ExpectedNonceBase64)
	if req.Name == "" || req.Method == "" {
		return workloadAttesterTrustSourceRequest{}, errStatus(http.StatusBadRequest, "name and method are required")
	}
	if req.Enabled == nil {
		on := true
		req.Enabled = &on
	}
	if err := validateWorkloadAttesterTrustMaterial(req.Method, req.JWKS, req.RootCertsPEM, req.ExpectedNonceBase64); err != nil {
		return workloadAttesterTrustSourceRequest{}, err
	}
	req.AllowedOwners = normalizeAllowedOwners(req.AllowedOwners)
	if err := validateWorkloadAttesterGitHubPins(req); err != nil {
		return workloadAttesterTrustSourceRequest{}, err
	}
	if err := requireWorkloadAttesterAudience(req); err != nil {
		return workloadAttesterTrustSourceRequest{}, err
	}
	accounts, err := normalizeWorkloadAttesterAccounts(req)
	if err != nil {
		return workloadAttesterTrustSourceRequest{}, err
	}
	req.AllowedAccounts = accounts
	namespaces, err := normalizeWorkloadAttesterNamespaces(req)
	if err != nil {
		return workloadAttesterTrustSourceRequest{}, err
	}
	req.AllowedNamespaces = namespaces
	if req.AllowedServiceAccounts, err = normalizeWorkloadAttesterServiceAccounts(req); err != nil {
		return workloadAttesterTrustSourceRequest{}, err
	}
	if err := validateWorkloadAttesterMaxAge(req); err != nil {
		return workloadAttesterTrustSourceRequest{}, err
	}
	req.JWKS = normalizeJWKSForMethod(req.Method, req.JWKS)
	req.RootCertsPEM = normalizePEMList(req.RootCertsPEM)
	return req, nil
}

// requireWorkloadAttesterAudience refuses a JWT trust source that would accept a
// platform token minted for another relying party: a Kubernetes source needs
// the issuer and audience it trusts, and a GitHub source needs its audience
// (the issuer defaults to GitHub's). gcp_iit already requires both through its
// project binding (C0066).
func requireWorkloadAttesterAudience(req workloadAttesterTrustSourceRequest) error {
	switch req.Method {
	case "k8s_sat":
		if req.Issuer == "" || req.Audience == "" {
			return errStatus(http.StatusBadRequest, "issuer and audience are required for k8s_sat")
		}
	case "github_oidc":
		if req.Audience == "" {
			return errStatus(http.StatusBadRequest, "audience is required for github_oidc")
		}
	}
	return nil
}

const maxWorkloadAttesterAccounts = 256

// Bounds for max_age_seconds (M0037): a minute covers clock skew and a fetch
// round trip; a year is longer than any useful launch-age policy.
const (
	minWorkloadAttesterMaxAgeSeconds = 60
	maxWorkloadAttesterMaxAgeSeconds = 365 * 24 * 60 * 60
)

// validateWorkloadAttesterMaxAge accepts max_age_seconds for the cloud
// document methods only; zero leaves the age unlimited.
func validateWorkloadAttesterMaxAge(req workloadAttesterTrustSourceRequest) error {
	if req.MaxAgeSeconds == 0 {
		return nil
	}
	if req.Method != "aws_iid" && req.Method != "azure_imds" {
		return errStatus(http.StatusBadRequest, "max_age_seconds applies to aws_iid and azure_imds sources only")
	}
	if req.MaxAgeSeconds < minWorkloadAttesterMaxAgeSeconds || req.MaxAgeSeconds > maxWorkloadAttesterMaxAgeSeconds {
		return errStatus(http.StatusBadRequest, "max_age_seconds must be between 60 and 31536000")
	}
	return nil
}

var kubernetesNamespacePattern = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)

// normalizeWorkloadAttesterNamespaces validates the optional namespace list of
// a k8s_sat source (C0066). Empty keeps any namespace of the named cluster.
func normalizeWorkloadAttesterNamespaces(req workloadAttesterTrustSourceRequest) ([]string, error) {
	if req.Method != "k8s_sat" {
		if req.AllowedNamespaces != nil {
			return nil, errStatus(http.StatusBadRequest, "allowed_namespaces applies to k8s_sat sources only")
		}
		return nil, nil
	}
	if len(req.AllowedNamespaces) > maxWorkloadAttesterAccounts {
		return nil, errStatus(http.StatusBadRequest, "allowed_namespaces accepts at most 256 entries")
	}
	var out []string
	seen := map[string]bool{}
	for _, value := range req.AllowedNamespaces {
		value = strings.TrimSpace(value)
		if !kubernetesNamespacePattern.MatchString(value) {
			return nil, errStatus(http.StatusBadRequest, "allowed_namespaces must contain Kubernetes namespace names")
		}
		if !seen[value] {
			seen[value] = true
			out = append(out, value)
		}
	}
	return out, nil
}

// normalizeWorkloadAttesterServiceAccounts validates the optional account list
// of a k8s_sat source. Empty keeps any account of the allowed namespaces.
func normalizeWorkloadAttesterServiceAccounts(req workloadAttesterTrustSourceRequest) ([]string, error) {
	if req.Method != "k8s_sat" {
		if req.AllowedServiceAccounts != nil {
			return nil, errStatus(http.StatusBadRequest, "allowed_service_accounts applies to k8s_sat sources only")
		}
		return nil, nil
	}
	if len(req.AllowedServiceAccounts) > maxWorkloadAttesterAccounts {
		return nil, errStatus(http.StatusBadRequest, "allowed_service_accounts accepts at most 256 entries")
	}
	var out []string
	for _, value := range req.AllowedServiceAccounts {
		value = strings.TrimSpace(value)
		namespace, name, found := strings.Cut(value, "/")
		if !found || !kubernetesNamespacePattern.MatchString(namespace) || !kubernetesServiceAccountPattern.MatchString(name) {
			return nil, errStatus(http.StatusBadRequest, "allowed_service_accounts must list accounts as namespace/name")
		}
		if len(req.AllowedNamespaces) > 0 && !slices.Contains(req.AllowedNamespaces, namespace) {
			return nil, errStatus(http.StatusBadRequest, "allowed_service_accounts names an account outside allowed_namespaces")
		}
		if !slices.Contains(out, value) {
			out = append(out, value)
		}
	}
	return out, nil
}

var (
	kubernetesServiceAccountPattern = regexp.MustCompile(`^[a-z0-9]([-.a-z0-9]{0,251}[a-z0-9])?$`)
	awsAccountIDPattern             = regexp.MustCompile(`^[0-9]{12}$`)
	gcpProjectIDPattern             = regexp.MustCompile(`^[a-z][a-z0-9-]{4,28}[a-z0-9]$`)
	azureSubscriptionIDPattern      = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

// normalizeWorkloadAttesterAccounts requires a cloud source to name the
// accounts it serves. The provider signs every customer's machines with the
// same keys, so without this list a proof from anyone's account would verify.
func normalizeWorkloadAttesterAccounts(req workloadAttesterTrustSourceRequest) ([]string, error) {
	if !store.WorkloadAttesterMethodNeedsAccountBinding(req.Method) {
		if req.AllowedAccounts != nil {
			return nil, errStatus(http.StatusBadRequest, "allowed_accounts applies to aws_iid, azure_imds and gcp_iit sources only")
		}
		return nil, nil
	}
	var pattern *regexp.Regexp
	var want string
	switch req.Method {
	case "aws_iid":
		pattern, want = awsAccountIDPattern, "12-digit AWS account IDs"
	case "gcp_iit":
		pattern, want = gcpProjectIDPattern, "Google Cloud project IDs"
		if req.Issuer == "" || req.Audience == "" {
			return nil, errStatus(http.StatusBadRequest, "issuer and audience are required for gcp_iit")
		}
	default:
		pattern, want = azureSubscriptionIDPattern, "Azure subscription IDs (lower-case UUIDs)"
	}
	if len(req.AllowedAccounts) > maxWorkloadAttesterAccounts {
		return nil, errStatus(http.StatusBadRequest, "allowed_accounts accepts at most 256 entries")
	}
	out := make([]string, 0, len(req.AllowedAccounts))
	seen := map[string]bool{}
	for _, value := range req.AllowedAccounts {
		value = strings.TrimSpace(value)
		if req.Method == "azure_imds" {
			value = strings.ToLower(value)
		}
		if !pattern.MatchString(value) {
			return nil, errStatus(http.StatusBadRequest, "allowed_accounts must contain "+want)
		}
		if !seen[value] {
			seen[value] = true
			out = append(out, value)
		}
	}
	if len(out) == 0 {
		return nil, errStatus(http.StatusBadRequest, "allowed_accounts is required for "+req.Method+": name at least one of your "+want)
	}
	return out, nil
}

// normalizeAllowedOwners lower-cases and de-duplicates GitHub owner pins:
// GitHub treats owner names without regard to case.
func normalizeAllowedOwners(values []string) []string {
	out := make([]string, 0, len(values))
	seen := map[string]bool{}
	for _, v := range values {
		v = strings.ToLower(strings.TrimSpace(v))
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}

func validateWorkloadAttesterGitHubPins(req workloadAttesterTrustSourceRequest) error {
	hasOwnerNames := len(req.AllowedOwners) > 0
	if req.Method != "github_oidc" {
		if hasOwnerNames || req.AllowedOwnerIDs != nil || req.AllowedRepositoryIDs != nil {
			return errStatus(http.StatusBadRequest, "GitHub pin fields apply to github_oidc sources only")
		}
		if req.SelfAuthenticating {
			return errStatus(http.StatusBadRequest, "self_authenticating is available for github_oidc sources only")
		}
	}
	if req.Method == "github_oidc" && len(req.AllowedOwnerIDs) == 0 && len(req.AllowedRepositoryIDs) == 0 {
		return errStatus(http.StatusBadRequest, "github_oidc requires an immutable pin in allowed_owner_ids or allowed_repository_ids")
	}
	return nil
}

func decodeWorkloadAttesterTrustSourceRotateRequest(r *http.Request, existing store.WorkloadAttesterTrustSource) (workloadAttesterTrustSourceRotateRequest, error) {
	var raw json.RawMessage
	if err := decodeJSON(r, &raw); err != nil {
		return workloadAttesterTrustSourceRotateRequest{}, errWithStatus(http.StatusBadRequest, err)
	}
	if len(raw) == 0 {
		raw = json.RawMessage(`{}`)
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil || obj == nil {
		return workloadAttesterTrustSourceRotateRequest{}, errStatus(http.StatusBadRequest, "request body must be a JSON object")
	}
	if containsInlineSecret(obj) {
		return workloadAttesterTrustSourceRotateRequest{}, errStatus(http.StatusBadRequest, "workload attester trust-source rotation accepts public trust material and references, not inline secrets")
	}
	for field := range obj {
		switch strings.ToLower(field) {
		case "allowed_owner_ids", "allowed_repository_ids":
			return workloadAttesterTrustSourceRotateRequest{}, errStatus(http.StatusBadRequest, "update the trust source to change its GitHub pins")
		}
	}
	var req workloadAttesterTrustSourceRotateRequest
	if err := decodeStrictRaw(r.Context(), raw, &req); err != nil {
		return workloadAttesterTrustSourceRotateRequest{}, errStatus(http.StatusBadRequest, "invalid workload attester trust-source rotation request: "+err.Error())
	}
	req.Issuer = coalesceTrimmed(req.Issuer, existing.Issuer)
	req.Audience = coalesceTrimmed(req.Audience, existing.Audience)
	req.ExpectedNonceBase64 = coalesceTrimmed(req.ExpectedNonceBase64, existing.ExpectedNonceBase64)
	if err := requireWorkloadAttesterAudience(workloadAttesterTrustSourceRequest{Method: existing.Method, Issuer: req.Issuer, Audience: req.Audience}); err != nil {
		return workloadAttesterTrustSourceRotateRequest{}, err
	}
	if len(req.JWKS) == 0 {
		req.JWKS = existing.JWKS
	}
	if req.RootCertsPEM == nil {
		req.RootCertsPEM = existing.RootCertsPEM
	}
	req.RootCertsPEM = normalizePEMList(req.RootCertsPEM)
	req.Reason = strings.TrimSpace(req.Reason)
	if err := validateWorkloadAttesterTrustMaterial(existing.Method, req.JWKS, req.RootCertsPEM, req.ExpectedNonceBase64); err != nil {
		return workloadAttesterTrustSourceRotateRequest{}, err
	}
	req.JWKS = normalizeJWKSForMethod(existing.Method, req.JWKS)
	return req, nil
}

func validateWorkloadAttesterTrustMaterial(method string, jwks json.RawMessage, roots []string, expectedNonce string) error {
	roots = normalizePEMList(roots)
	switch method {
	case "k8s_sat", "gcp_iit", "github_oidc":
		if len(jwks) == 0 || string(jwks) == "{}" {
			return errStatus(http.StatusBadRequest, "jwks is required for "+method)
		}
		if _, err := crypto.ParseJWKS(jwks); err != nil {
			return errStatus(http.StatusBadRequest, "jwks is invalid: "+err.Error())
		}
	case "aws_iid", "azure_imds":
		if len(roots) == 0 {
			return errStatus(http.StatusBadRequest, "root_certs_pem is required for "+method)
		}
		if err := validatePublicCertPEMList(roots); err != nil {
			return err
		}
	case "tpm":
		if len(roots) == 0 {
			return errStatus(http.StatusBadRequest, "root_certs_pem is required for tpm")
		}
		if err := validatePublicCertPEMList(roots); err != nil {
			return err
		}
		// C0385: a quote is made over a challenge the control plane issues
		// per request. The stored nonce is no longer read; it is still
		// validated when sent so an old client's request is not half-accepted.
		if expectedNonce == "" {
			return nil
		}
		if raw, err := base64.StdEncoding.DecodeString(expectedNonce); err != nil || len(raw) == 0 {
			return errStatus(http.StatusBadRequest, "expected_nonce_base64 must be non-empty standard base64")
		}
	default:
		return errStatus(http.StatusBadRequest, "method must be one of aws_iid, azure_imds, gcp_iit, github_oidc, k8s_sat, or tpm")
	}
	return nil
}

func validatePublicCertPEMList(certs []string) error {
	certs = normalizePEMList(certs)
	if len(certs) == 0 {
		return errStatus(http.StatusBadRequest, "root_certs_pem must contain at least one public certificate")
	}
	for _, pemText := range certs {
		if strings.Contains(pemText, "PRIVATE KEY") {
			return errStatus(http.StatusBadRequest, "root_certs_pem must contain public certificates, not private keys")
		}
		if _, err := certinfo.Inspect([]byte(pemText)); err != nil {
			return errStatus(http.StatusBadRequest, "root_certs_pem contains an invalid certificate: "+err.Error())
		}
	}
	return nil
}

func normalizeJWKSForMethod(method string, jwks json.RawMessage) json.RawMessage {
	switch method {
	case "k8s_sat", "gcp_iit", "github_oidc":
		if len(jwks) > 0 {
			return jwks
		}
	}
	return json.RawMessage(`{}`)
}

func normalizePEMList(values []string) []string {
	out := make([]string, 0, len(values))
	for _, v := range values {
		v = strings.TrimSpace(v)
		if v != "" {
			out = append(out, v)
		}
	}
	return out
}

func coalesceTrimmed(value, fallback string) string {
	if strings.TrimSpace(value) == "" {
		return strings.TrimSpace(fallback)
	}
	return strings.TrimSpace(value)
}

func toWorkloadAttesterTrustSourceResponses(recs []store.WorkloadAttesterTrustSource) []workloadAttesterTrustSourceResponse {
	items := make([]workloadAttesterTrustSourceResponse, 0, len(recs))
	for _, rec := range recs {
		items = append(items, toWorkloadAttesterTrustSourceResponse(rec))
	}
	return items
}

func toWorkloadAttesterTrustSourceResponse(rec store.WorkloadAttesterTrustSource) workloadAttesterTrustSourceResponse {
	jwks := rec.JWKS
	if len(jwks) == 0 {
		jwks = json.RawMessage(`{}`)
	}
	roots := rec.RootCertsPEM
	if roots == nil {
		roots = []string{}
	}
	owners := rec.AllowedOwners
	if owners == nil {
		owners = []string{}
	}
	ownerIDs, repositoryIDs := rec.AllowedOwnerIDs, rec.AllowedRepositoryIDs
	if ownerIDs == nil {
		ownerIDs = []string{}
	}
	if repositoryIDs == nil {
		repositoryIDs = []string{}
	}
	accounts := rec.AllowedAccounts
	if accounts == nil {
		accounts = []string{}
	}
	namespaces := rec.AllowedNamespaces
	if namespaces == nil {
		namespaces = []string{}
	}
	out := workloadAttesterTrustSourceResponse{
		AllowedNamespaces: namespaces, MaxAgeSeconds: rec.MaxAgeSeconds,
		AllowedServiceAccounts: append([]string{}, rec.AllowedServiceAccounts...),
		ID:                     rec.ID, TenantID: rec.TenantID, Name: rec.Name, Method: rec.Method,
		Issuer: rec.Issuer, Audience: rec.Audience, JWKS: jwks, RootCertsPEM: roots,
		ExpectedNonceBase64: rec.ExpectedNonceBase64, Enabled: rec.Enabled,
		ConfiguredEnabled:  rec.ConfiguredEnabled,
		SelfAuthenticating: rec.SelfAuthenticating, AllowedOwners: owners,
		AllowedOwnerIDs: ownerIDs, AllowedRepositoryIDs: repositoryIDs,
		ImmutablePinRequired: rec.RequiresImmutableGitHubPin(),
		AllowedAccounts:      accounts, AccountBindingRequired: rec.RequiresAccountBinding(),
		AuthorityPending:    rec.AuthorityPending,
		AdminReviewRequired: rec.AdminReviewRequired,
		RevokedReason:       rec.RevokedReason, RotationVersion: rec.RotationVersion,
		CreatedAt: rec.CreatedAt.UTC().Format("2006-01-02T15:04:05Z07:00"),
		UpdatedAt: rec.UpdatedAt.UTC().Format("2006-01-02T15:04:05Z07:00"),
	}
	if rec.RevokedAt != nil {
		out.RevokedAt = rec.RevokedAt.UTC().Format("2006-01-02T15:04:05Z07:00")
	}
	if rec.LastRotatedAt != nil {
		out.LastRotatedAt = rec.LastRotatedAt.UTC().Format("2006-01-02T15:04:05Z07:00")
	}
	return out
}

func (a *API) writeWorkloadAttesterTrustSourceError(w http.ResponseWriter, err error) {
	if errors.Is(err, store.ErrWorkloadAttesterTrustSourceNotFound) {
		a.writeError(w, errStatus(http.StatusNotFound, "workload attester trust source not found"))
		return
	}
	a.writeError(w, err)
}

// ErrAttestedProofUsed is a proof that already got a certificate for another key
// or command.
var ErrAttestedProofUsed = errors.New("this proof was already used for another key or request. Each proof gets one certificate: obtain a new one, or repeat the first request with its own key")

// AttestedProofAlreadyUsed is the refusal of a proof that already got a
// certificate for another key or command. It is about the proof, not about the
// request's Idempotency-Key.
func AttestedProofAlreadyUsed(reference string) error {
	err := error(ErrAttestedProofUsed)
	if reference != "" {
		err = fmt.Errorf("%w (look up %s in the audit log)", err, reference)
	}
	return errStatusFrom(http.StatusConflict, err)
}
