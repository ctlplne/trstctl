// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"errors"
	"io"
	"net/http"
	"time"

	"trstctl.com/trstctl/internal/authz"
)

// DecodeJSON is the licensed-route wrapper for the core request decoder.
func DecodeJSON(r *http.Request, v any) error { return decodeJSON(r, v) }

// DecodeJSONStrict applies the same size and trailing-token limits as DecodeJSON
// and also rejects fields outside the exact wire struct. Use it for destructive
// commands where silently ignoring a caller-asserted control could be unsafe.
func DecodeJSONStrict(r *http.Request, v any) error {
	return decodeJSONWithLimitOptions(r, v, defaultRESTJSONBodyLimit, true)
}

// DecodeOptionalJSON is DecodeJSONStrict for a body that may be left out.
func DecodeOptionalJSON(r *http.Request, v any) error { return decodeOptionalJSON(r, v) }

// AuthenticatedPrincipalSubject returns the exact authenticated subject already
// placed in the request context by the shared authorization middleware. Licensed
// handlers use this instead of accepting caller-asserted operator identities.
func AuthenticatedPrincipalSubject(ctx context.Context) (string, error) {
	return requestPrincipalSubject(ctx)
}

// ErrStatus lets licensed route handlers return core problem+json errors without
// depending on unexported error types.
func ErrStatus(status int, detail string) error { return errStatus(status, detail) }

// ErrWithStatus wraps an arbitrary decode/domain error with an HTTP status for
// the shared problem+json writer.
func ErrWithStatus(status int, err error) error { return errWithStatus(status, err) }

// ErrorStatus reports the HTTP status an ErrStatus or ErrWithStatus error
// carries, or 0 for any other error. Licensed packages use it in tests.
func ErrorStatus(err error) int {
	var public *apiError
	if errors.As(err, &public) {
		return public.status
	}
	return 0
}

// ErrorDetail reports the public problem detail an ErrStatus or ErrWithStatus
// error carries, or "" for any other error, so a worker can state a refusal
// in the words an operator would have been shown.
func ErrorDetail(err error) string {
	var public *apiError
	if errors.As(err, &public) {
		return public.detail
	}
	return ""
}

// Permits reports whether the authenticated caller holds perm in the tenant at
// this moment, by role and by policy, so that a licensed handler never gives
// anybody more than they have.
func (a *API) Permits(r *http.Request, tenantID string, perm authz.Permission) bool {
	principal, err := a.principal(r)
	scope := authz.Scope{TenantID: tenantID}
	return err == nil && principal.Can(perm, scope) && a.checkABAC(r.Context(), r, principal, perm, scope) == nil
}

// SubjectRights answers what a person holds now, whoever is asking: their roles
// while they are a member, else the scopes of their live access keys. A licensed
// route uses it to notice that somebody who agreed to something no longer could.
func (a *API) SubjectRights(ctx context.Context, tenantID, subject string) (func(authz.Permission) bool, error) {
	found, err := a.secretAccessSubjectOf(ctx, tenantID, subject)
	if err != nil {
		return nil, err
	}
	return found.can, nil
}

// RequireMutationBody prevents an empty JSON request from matching a
// historical receipt recorded after its handler had consumed the body.
// Check the actual stream, including chunked uploads. The normal recorder
// still owns the size limit, binding, restoration and wiping of those bytes.
func RequireMutationBody(r *http.Request) {
	if r.Body == nil {
		r.Body = http.NoBody
	}
	r.Body = &requiredMutationBody{ReadCloser: r.Body}
}

type requiredMutationBody struct {
	io.ReadCloser
	received bool
}

func (b *requiredMutationBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if n > 0 {
		b.received = true
	}
	if !b.received && errors.Is(err, io.EOF) {
		return 0, io.ErrUnexpectedEOF
	}
	return n, err
}

// MutateWithBodyLimit is Mutate for a licensed route that takes a larger file.
func (a *API) MutateWithBodyLimit(w http.ResponseWriter, r *http.Request, idempotencyKey string, limit int64, fn func(ctx context.Context, tenantID string) (int, any, error)) {
	a.mutateWithBodyLimit(w, r, idempotencyKey, limit, fn)
}

// Mutate runs a licensed mutating handler through the same idempotency path as
// core routes.
func (a *API) Mutate(w http.ResponseWriter, r *http.Request, idempotencyKey string, fn func(ctx context.Context, tenantID string) (int, any, error)) {
	a.mutate(w, r, idempotencyKey, fn)
}

// ObserveFeature emits the shared per-feature telemetry signal for licensed
// route handlers.
func (a *API) ObserveFeature(feature, action string, start time.Time, err error) {
	a.observeFeature(feature, action, start, err)
}

// Tenant resolves the authenticated caller's tenant for a licensed READ handler,
// the same way Mutate resolves it for a licensed write. It is the feature-neutral
// read seam: a licensed GET handler (which does not go through Mutate) uses it to
// scope its query to the caller's tenant without the core importing ee/. It
// returns false when no valid tenant is present (the handler should then refuse).
func (a *API) Tenant(r *http.Request) (string, bool) { return a.tenant(r) }

// WriteJSON, WriteError, and WriteProblemUnauthorized complete the licensed
// READ seam that Tenant opened: a licensed GET handler does not go through
// Mutate, so without these it could not render a response without the MPL
// core exporting its problem+json machinery. They are thin pass-throughs, so
// a licensed route's error shape is identical to a core route's.
func (a *API) WriteJSON(w http.ResponseWriter, status int, v any) { a.writeJSON(w, status, v) }

func (a *API) WriteError(w http.ResponseWriter, err error) { a.writeError(w, err) }

func (a *API) WriteProblemUnauthorized(w http.ResponseWriter) {
	a.writeProblem(w, problemUnauthorized())
}

// MutateDurable is Mutate for a licensed command that records its own steps and
// waits for workers, so it holds no database transaction while it runs.
func (a *API) MutateDurable(w http.ResponseWriter, r *http.Request, idempotencyKey string, fn func(ctx context.Context, tenantID string) (int, any, error)) {
	a.mutateDurable(w, r, idempotencyKey, fn)
}

// PrincipalPermits asks for another person what Permits asks for the caller: the
// right itself and every rule about the address of r.
func (a *API) PrincipalPermits(r *http.Request, principal authz.Principal, perm authz.Permission) bool {
	scope := authz.Scope{TenantID: principal.TenantID}
	return principal.Can(perm, scope) && a.checkABAC(r.Context(), r, principal, perm, scope) == nil
}
