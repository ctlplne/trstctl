// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	uuidpkg "github.com/google/uuid"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/api/problem"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// cachedResponse is the response envelope stored by the idempotency recorder so
// a replayed key returns the identical status and body.
type cachedResponse struct {
	Status                  int             `json:"s"`
	Body                    json.RawMessage `json:"b"`
	Binding                 string          `json:"h,omitempty"`
	ContentType             string          `json:"c,omitempty"`
	SchedulerTerminalDigest string          `json:"t,omitempty"`
	RotationReferenceView   int             `json:"r,omitempty"`
}

type preparedSchedulerResponseView struct {
	body           json.RawMessage
	terminalDigest string
}

func cachedResponseContentType(body any) string {
	if _, ok := body.(*problem.Problem); ok {
		return problem.MediaType
	}
	return ""
}

func writeCachedResponseContentType(w http.ResponseWriter, contentType string) error {
	switch contentType {
	case "":
		w.Header().Set("Content-Type", "application/json")
	case problem.MediaType:
		w.Header().Set("Content-Type", problem.MediaType)
	default:
		return errors.New("api: cached response has unsupported content type")
	}
	return nil
}

type secretResponse interface {
	wipeSecrets()
}

// allowHTTPIdempotencyKey reserves colon-separated recorder keys for internal
// receivers, except the exact request-scoped keys on the issuance workflow's
// own routes. A completed or pending pre-upgrade HTTP claim with the same exact
// authenticated binding remains replayable; an unclaimed or foreign claim never
// reaches the recorder. The latter two cases have one response, so callers
// cannot probe whether an internal receiver key exists.
func (a *API) allowHTTPIdempotencyKey(w http.ResponseWriter, r *http.Request, tenantID, key, binding string) bool {
	if !strings.Contains(key, ":") || strings.TrimSpace(r.Header.Get("Idempotency-Key")) != key {
		return true
	}
	if issuanceRequestHTTPKey(r, key) {
		return true
	}
	_, err := a.idem.BoundResultCompleted(r.Context(), tenantID, key, binding)
	switch {
	case err == nil, errors.Is(err, orchestrator.ErrInProgress), errors.Is(err, orchestrator.ErrEffectIndeterminate):
		return true
	case errors.Is(err, orchestrator.ErrIdempotencyNotFound), errors.Is(err, orchestrator.ErrIdempotencyConflict):
		a.writeError(w, errStatus(http.StatusBadRequest, "Idempotency-Key uses a reserved internal format; use a key without ':'"))
		return false
	default:
		a.writeError(w, err)
		return false
	}
}

// issuanceRequestHTTPKey admits the product's request-scoped public workflow
// keys only on their exact mutation routes. Other colon keys remain reserved.
func issuanceRequestHTTPKey(r *http.Request, key string) bool {
	if r.Method != http.MethodPost {
		return false
	}
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if len(parts) == 5 && parts[0] == "api" && parts[1] == "v1" && parts[2] == "issuance-requests" {
		id, err := uuidpkg.Parse(parts[3])
		if err != nil || id.String() != parts[3] {
			return false
		}
		switch parts[4] {
		case "prepare":
			return key == "issuance-request-prepare:"+parts[3]
		case "complete":
			return key == "issuance-request-complete:"+parts[3]
		}
	}
	if len(parts) == 5 && parts[0] == "api" && parts[1] == "v1" && parts[2] == "identities" && parts[4] == "transitions" {
		identityID, err := uuidpkg.Parse(parts[3])
		if err != nil || identityID.String() != parts[3] {
			return false
		}
		const prefix = "issuance-request-issue:"
		id, err := uuidpkg.Parse(strings.TrimPrefix(key, prefix))
		return strings.HasPrefix(key, prefix) && err == nil && key == prefix+id.String()
	}
	return false
}

// mutate runs a mutating operation under an idempotency key (AN-5): a replay
// returns the original response without re-executing. It requires a tenant and a
// non-empty key, both surfaced as problem+json.
func (a *API) mutate(w http.ResponseWriter, r *http.Request, idempotencyKey string, fn func(ctx context.Context, tenantID string) (int, any, error)) {
	a.mutateWithRecorder(w, r, idempotencyKey, "", fn, false)
}

// mutateBound is mutate with a command-specific binding on the claim path:
// identical in-flight requests coalesce and replay the one execution. The
// secret-store mutations use it (DP2-053): their fence-based callbacks are
// durable across processes, but running them concurrently for one key from the
// durable path let a second execution observe a half-committed state.
func (a *API) mutateBound(w http.ResponseWriter, r *http.Request, idempotencyKey, binding string, fn func(ctx context.Context, tenantID string) (int, any, error)) {
	a.mutateWithRecorder(w, r, idempotencyKey, binding, fn, false)
}

// mutateDurable wraps a mutation whose callback is itself an independently
// durable, idempotent state machine (normally event -> projection -> outbox). It
// preserves the identical HTTP response for replay, but unlike mutate it releases
// the tenant transaction before the callback waits for an external worker. This
// prevents a slow provider from consuming the API subsystem's PostgreSQL pool.
func (a *API) mutateDurable(w http.ResponseWriter, r *http.Request, idempotencyKey string, fn func(ctx context.Context, tenantID string) (int, any, error)) {
	a.mutateWithRecorder(w, r, idempotencyKey, "", fn, true)
}

// mutateDurableBound is mutateDurable plus an immutable, non-secret digest of
// the authenticated principal and canonical request. The raw header value still
// reaches the AN-5 recorder; the binding prevents the same key from replaying a
// cached success for a different command or caller.
func (a *API) mutateDurableBound(w http.ResponseWriter, r *http.Request, idempotencyKey, binding string, fn func(ctx context.Context, tenantID string) (int, any, error)) {
	a.mutateWithRecorder(w, r, idempotencyKey, binding, fn, true)
}

// mutateWithBodyLimit is mutate for a route whose own body limit is larger
// than the shared REST JSON limit: a switching export, a predecessor's KRL, an
// ownership CSV. The fallback request binding reads and digests the whole body
// up to bodyLimit instead of refusing everything above 1 MiB, so the route
// accepts the size it documents, and a body that differs anywhere in it is a
// different command. A body at or under the shared limit binds exactly as it
// does under mutate, so a response recorded before a route moved here still
// replays.
func (a *API) mutateWithBodyLimit(w http.ResponseWriter, r *http.Request, idempotencyKey string, bodyLimit int64, fn func(ctx context.Context, tenantID string) (int, any, error)) {
	a.mutateWithRecorderLimit(w, r, idempotencyKey, "", fn, false, bodyLimit, nil)
}

// mutatePublicTenantBound applies AN-5 to a deliberately public credential
// exchange after the handler has resolved its tenant lookup hint. The synthetic
// principal carries only that already-resolved tenant into the common recorder;
// it is not authentication or authorization, and a mandatory caller-supplied
// binding prevents the recorder from deriving authority from it.
func (a *API) mutatePublicTenantBound(w http.ResponseWriter, r *http.Request, tenantID, idempotencyKey, binding string, fn func(ctx context.Context, tenantID string) (int, any, error)) {
	if tenantID == "" || binding == "" {
		a.writeError(w, errors.New("api: public mutation is missing exact tenant or request binding"))
		return
	}
	ctx := context.WithValue(r.Context(), principalCtxKey, authz.Principal{
		TenantID: tenantID,
		Subject:  "public-credential-exchange",
	})
	a.mutateWithRecorder(w, r.WithContext(ctx), idempotencyKey, binding, fn, false)
}

// mutatePreparedDurableBound is the scheduler-style durable path where the
// receiver's immutable work snapshot must be created in the exact transaction
// that first binds the outer key. The verifier compares the terminal receiver
// bytes before the outer protected result is committed.
func (a *API) mutatePreparedDurableBound(
	w http.ResponseWriter,
	r *http.Request,
	idempotencyKey, binding string,
	prepare func(context.Context, string, pgx.Tx) (orchestrator.PreparedDurableEffectClaim, error),
	verifyTerminal func(context.Context, string, pgx.Tx, []byte) error,
	fn func(context.Context, string) (int, any, error),
	present func(context.Context, string, []byte) ([]byte, error),
) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problem.New(http.StatusUnauthorized, "missing or invalid tenant"))
		return
	}
	if idempotencyKey == "" {
		a.writeProblem(w, problem.New(http.StatusBadRequest, "Idempotency-Key header is required for mutations"))
		return
	}
	if binding == "" || prepare == nil || verifyTerminal == nil || fn == nil {
		a.writeError(w, errors.New("api: prepared durable mutation is missing exact authority"))
		return
	}
	if !a.allowHTTPIdempotencyKey(w, r, tenantID, idempotencyKey, binding) {
		return
	}
	recordResult := func(ctx context.Context) ([]byte, error) {
		status, body, err := fn(ctx, tenantID)
		if err != nil {
			return nil, err
		}
		digest := ""
		if view, ok := body.(preparedSchedulerResponseView); ok {
			body = view.body
			digest = view.terminalDigest
		}
		bodyJSON := json.RawMessage("null")
		if body != nil {
			encoded, err := json.Marshal(body)
			if err != nil {
				return nil, err
			}
			defer secret.Wipe(encoded)
			bodyJSON = encoded
		}
		return json.Marshal(cachedResponse{
			Status: status, Body: bodyJSON, Binding: binding,
			ContentType: cachedResponseContentType(body), SchedulerTerminalDigest: digest,
		})
	}
	ctx, done := a.changeContext(r)
	defer done()
	raw, err := a.idem.DoPreparedDurableEffectBound(
		ctx, tenantID, idempotencyKey, binding,
		func(ctx context.Context, tx pgx.Tx) (orchestrator.PreparedDurableEffectClaim, error) {
			return prepare(ctx, tenantID, tx)
		},
		func(ctx context.Context, tx pgx.Tx, plaintext []byte) error {
			return verifyTerminal(ctx, tenantID, tx, plaintext)
		},
		recordResult,
	)
	if err != nil {
		if errors.Is(err, orchestrator.ErrIdempotencyConflict) || errors.Is(err, store.ErrIdempotencyConflict) {
			err = errStatus(http.StatusConflict, "Idempotency-Key was already used for a different authenticated request")
		}
		a.writeError(w, err)
		return
	}
	defer secret.Wipe(raw)
	var cached cachedResponse
	if err := json.Unmarshal(raw, &cached); err != nil {
		a.writeError(w, err)
		return
	}
	defer secret.Wipe(cached.Body)
	if !crypto.ConstantTimeEqual([]byte(cached.Binding), []byte(binding)) {
		a.writeError(w, errStatus(http.StatusConflict, "Idempotency-Key was already used for a different authenticated request"))
		return
	}
	if cached.Status == http.StatusNoContent {
		w.WriteHeader(cached.Status)
		return
	}
	body := []byte(cached.Body)
	if present != nil && cached.SchedulerTerminalDigest == "" {
		var err error
		body, err = present(r.Context(), tenantID, cached.Body)
		if err != nil {
			a.writeError(w, err)
			return
		}
	}
	if err := writeCachedResponseContentType(w, cached.ContentType); err != nil {
		a.writeError(w, err)
		return
	}
	w.WriteHeader(cached.Status)
	_, _ = w.Write(body)
}

// waitingAnswer is the answer of a command that is not finished, with the status and body that the
// caller reads: it waits for a second decision, or a part of it failed and repeating it tries
// that part again. It is not recorded under the Idempotency-Key, so that the same command,
// repeated under the same key, runs.
type waitingAnswer struct {
	status int
	body   any
}

func (e *waitingAnswer) Error() string { return "the command waits for a second decision" }

func (a *API) mutateWithRecorder(w http.ResponseWriter, r *http.Request, idempotencyKey, binding string, fn func(ctx context.Context, tenantID string) (int, any, error), durable bool) {
	a.mutateWithRecorderLimit(w, r, idempotencyKey, binding, fn, durable, defaultRESTJSONBodyLimit, nil)
}

// mutationResponseView applies a route-specific display policy after the
// original protected response and authenticated request binding are verified.
// Its route must render newly recorded successful results using the current
// reference view before returning them to the recorder.
type mutationResponseView func(ctx context.Context, tenantID string, body []byte, classified bool) ([]byte, error)

func (a *API) mutateWithReferenceView(
	w http.ResponseWriter, r *http.Request, idempotencyKey, binding string,
	fn func(context.Context, string) (int, any, error), durable bool, present mutationResponseView,
) {
	a.mutateWithRecorderLimit(w, r, idempotencyKey, binding, fn, durable, defaultRESTJSONBodyLimit, present)
}

func (a *API) mutateWithRecorderLimit(w http.ResponseWriter, r *http.Request, idempotencyKey, binding string, fn func(ctx context.Context, tenantID string) (int, any, error), durable bool, bodyLimit int64, present mutationResponseView) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problem.New(http.StatusUnauthorized, "missing or invalid tenant"))
		return
	}
	if idempotencyKey == "" {
		a.writeProblem(w, problem.New(http.StatusBadRequest, "Idempotency-Key header is required for mutations"))
		return
	}
	if binding == "" {
		principal, err := requestPrincipalSubject(r.Context())
		if err != nil {
			a.writeError(w, err)
			return
		}
		var body []byte
		binding, body, err = mutationRequestBindingLimit(r, principal, bodyLimit)
		defer secret.Wipe(body)
		if err != nil {
			a.writeError(w, err)
			return
		}
	}
	if !a.allowHTTPIdempotencyKey(w, r, tenantID, idempotencyKey, binding) {
		return
	}

	var firstResponse []byte
	defer func() { secret.Wipe(firstResponse) }()
	recordResult := func(ctx context.Context) ([]byte, error) {
		var (
			status int
			body   any
			ferr   error
		)
		apply := func() error {
			status, body, ferr = fn(ctx, tenantID)
			return ferr
		}
		if compare, _ := r.Context().Value(revisionPreconditionKey{}).(revisionPrecondition); compare != nil {
			ferr = compare(ctx, tenantID, apply)
		} else {
			_ = apply()
		}
		if ferr != nil {
			if refusesInput(ferr) {
				ferr = orchestrator.RefusedInput(ferr)
			}
			return nil, ferr
		}
		bodyJSON := json.RawMessage("null")
		if body != nil {
			if sr, ok := body.(secretResponse); ok {
				defer sr.wipeSecrets()
			}
			bj, mErr := json.Marshal(body)
			if mErr != nil {
				return nil, mErr
			}
			defer secret.Wipe(bj)
			bodyJSON = bj
		}
		referenceVersion := 0
		if present != nil && status >= 200 && status < 300 {
			referenceVersion = 1
		}
		full, mErr := json.Marshal(cachedResponse{
			Status: status, Body: bodyJSON, Binding: binding,
			ContentType: cachedResponseContentType(body), RotationReferenceView: referenceVersion,
		})
		if mErr != nil || len(bodyJSON) <= maxRecordedMutationResultBytes {
			return full, mErr
		}
		// N0116: this caller still gets its response; the durable record keeps
		// a small marker, so one oversized response cannot fill the
		// idempotency table or a backup line.
		firstResponse = full
		return json.Marshal(oversizedMutationResultMarker(binding))
	}
	var (
		raw []byte
		err error
	)
	ctx, done := a.changeContext(r)
	defer done()
	if durable {
		raw, err = a.idem.DoDurableEffectBound(ctx, tenantID, idempotencyKey, binding, recordResult)
	} else {
		raw, err = a.idem.DoBound(ctx, tenantID, idempotencyKey, binding, recordResult)
	}
	var waiting *waitingAnswer
	if errors.As(err, &waiting) {
		a.writeJSON(w, waiting.status, waiting.body)
		return
	}
	if err != nil {
		if errors.Is(err, orchestrator.ErrIdempotencyConflict) || errors.Is(err, store.ErrIdempotencyConflict) {
			err = errStatus(http.StatusConflict, "Idempotency-Key was already used for a different authenticated request")
		}
		a.recordSelfApprovalRefusal(ctx, tenantID, r, err)
		a.writeError(w, a.sayWhoDecides(r, tenantID, err))
		return
	}
	if firstResponse != nil {
		secret.Wipe(raw)
		raw, firstResponse = firstResponse, nil
	}
	a.writeBoundMutationResponse(w, r.Context(), tenantID, binding, raw, present)
}

// refusesInput holds for an error that says the request itself is wrong: the caller has to
// change it, and the command did nothing.
func refusesInput(err error) bool {
	var refusal *apiError
	return errors.As(err, &refusal) && (refusal.status == http.StatusBadRequest || refusal.status == http.StatusUnprocessableEntity)
}

// maxRecordedMutationResultBytes bounds the response body one idempotency
// record keeps (N0116). A larger response is served once to the caller that
// produced it; a replay of the same key learns that the mutation completed.
const maxRecordedMutationResultBytes = 4 << 20

func oversizedMutationResultMarker(binding string) cachedResponse {
	body, _ := json.Marshal(problem.New(http.StatusConflict,
		"this mutation already completed, and its response was too large to keep for replay; read the resource to see its state"))
	return cachedResponse{Status: http.StatusConflict, Body: body, Binding: binding, ContentType: problem.MediaType}
}

func (a *API) writeBoundMutationResponse(w http.ResponseWriter, ctx context.Context, tenantID, binding string, raw []byte, present mutationResponseView) {
	defer secret.Wipe(raw)
	var c cachedResponse
	if err := json.Unmarshal(raw, &c); err != nil {
		a.writeError(w, err)
		return
	}
	defer secret.Wipe(c.Body)
	if (c.Binding != "" || binding != "") && !crypto.ConstantTimeEqual([]byte(c.Binding), []byte(binding)) {
		a.writeError(w, errStatus(http.StatusConflict, "Idempotency-Key was already used for a different authenticated request"))
		return
	}
	if c.Status == http.StatusNoContent {
		w.WriteHeader(c.Status)
		return
	}
	body := []byte(c.Body)
	if present != nil && c.Status >= 200 && c.Status < 300 {
		view, err := present(ctx, tenantID, c.Body, c.RotationReferenceView == 1)
		if err != nil {
			a.writeError(w, err)
			return
		}
		body = view
		defer secret.Wipe(view)
	}
	if err := writeCachedResponseContentType(w, c.ContentType); err != nil {
		a.writeError(w, err)
		return
	}
	w.WriteHeader(c.Status)
	_, _ = w.Write(body)
}

// mutationRequestBinding scopes a raw Idempotency-Key to the authenticated
// caller and exact served request when a handler has no command-specific
// binding. The bounded request body is restored before the callback sees it and
// wiped when the mutation returns. Only its SHA-256 digest enters the binding.
func mutationRequestBinding(r *http.Request, principal string) (binding string, body []byte, err error) {
	return mutationRequestBindingLimit(r, principal, defaultRESTJSONBodyLimit)
}

// mutationRequestBindingLimit is mutationRequestBinding for a body of up to
// limit bytes.
func mutationRequestBindingLimit(r *http.Request, principal string, limit int64) (binding string, body []byte, err error) {
	if r.Body != nil {
		body, err = io.ReadAll(io.LimitReader(r.Body, limit+1))
		_ = r.Body.Close()
		if err != nil {
			secret.Wipe(body)
			return "", nil, errStatus(http.StatusBadRequest, "failed to read mutation request body")
		}
		if int64(len(body)) > limit {
			secret.Wipe(body)
			return "", nil, errStatus(http.StatusRequestEntityTooLarge, "mutation request body too large")
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
	}
	escapedPath, query := "", ""
	if r.URL != nil {
		escapedPath = r.URL.EscapedPath()
		query = r.URL.Query().Encode()
	}
	if len(body) == 0 && query == "" {
		// Preserve the durable v1 binding for truly bodyless/queryless commands:
		// their complete semantics already fit in principal+method+path.
		binding, err = mutationRouteBinding(principal, r.Method, escapedPath)
	} else {
		binding, err = mutationRequestRouteBinding(principal, r.Method, escapedPath, query, crypto.SHA256Hex(body))
	}
	if err != nil {
		secret.Wipe(body)
		return "", nil, err
	}
	return binding, body, nil
}

// mutationRouteBinding is the durable v1 binding for a request with no body and
// no query. Keeping it stable preserves safe replays across upgrades.
func mutationRouteBinding(principal, method, escapedPath string) (string, error) {
	material, err := json.Marshal(struct {
		Domain      string `json:"domain"`
		Principal   string `json:"principal"`
		Method      string `json:"method"`
		EscapedPath string `json:"escaped_path"`
	}{
		Domain:      "trstctl.api.mutation-route-binding.v1",
		Principal:   principal,
		Method:      method,
		EscapedPath: escapedPath,
	})
	if err != nil {
		return "", err
	}
	defer secret.Wipe(material)
	return crypto.SHA256Hex(material), nil
}

// mutationRequestRouteBinding hashes non-secret command coordinates and the
// bounded body digest. The v2 domain prevents it from being confused with the
// historical route-only binding or any subsystem-specific binding.
func mutationRequestRouteBinding(principal, method, escapedPath, query, bodyDigest string) (string, error) {
	material, err := json.Marshal(struct {
		Domain      string `json:"domain"`
		Principal   string `json:"principal"`
		Method      string `json:"method"`
		EscapedPath string `json:"escaped_path"`
		Query       string `json:"query"`
		BodyDigest  string `json:"body_digest"`
	}{
		Domain:      "trstctl.api.mutation-request-binding.v2",
		Principal:   principal,
		Method:      method,
		EscapedPath: escapedPath,
		Query:       query,
		BodyDigest:  bodyDigest,
	})
	if err != nil {
		return "", err
	}
	defer secret.Wipe(material)
	return crypto.SHA256Hex(material), nil
}
