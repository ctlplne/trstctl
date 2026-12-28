// SPDX-License-Identifier: LicenseRef-trstctl-EE

package provider

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"trstctl.com/trstctl/ee/billing"
	"trstctl.com/trstctl/ee/providerservices"
	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/api/problem"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/inputtext"
	"trstctl.com/trstctl/internal/license"
	"trstctl.com/trstctl/internal/orchestrator"
	corestore "trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/tenantnames"
)

// NewHandler returns the licensed Provider/MSP HTTP surface.
func NewHandler(cfg Config) http.Handler {
	h := &handler{
		svc: NewService(cfg), idem: cfg.Idempotency, saml: cfg.SAML, oidcLogin: cfg.OIDCLogin,
		scim:     newSCIMHandler(cfg.SCIM, cfg.Access, cfg.Mutations, cfg.Clock),
		evidence: cfg.Evidence, evidenceVerificationJWKS: append([]byte(nil), cfg.EvidenceVerificationJWKS...),
	}
	if h.scim != nil {
		h.scim.writable = func() bool { return h.svc.license.Mode(license.FeatureProviderPlane) == license.ModeEnabled }
	}
	return h
}

type handler struct {
	svc                      *Service
	idem                     *orchestrator.Idempotency
	saml                     *SAMLAuthenticator
	oidcLogin                *OIDCLogin
	scim                     *providerSCIMHandler
	evidence                 billing.EvidenceDeps
	evidenceVerificationJWKS []byte
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// A browser session asks the identity provider again when its last answer is due.
	if h.oidcLogin != nil && h.oidcLogin.holdsSession(r) {
		h.oidcLogin.Revalidate(w, r)
	}
	if h.svc == nil || h.svc.license.Mode(license.FeatureProviderPlane) == license.ModeOff {
		http.NotFound(w, r)
		return
	}
	if h.serveIdentityRoute(w, r) {
		return
	}
	// Every other route is an act of the Provider plane. It is asked here once, before a
	// stored receipt can answer, so that no route can leave the second factor out. Ending
	// one's own session is the exception.
	if op, ok := h.operatorFromRequest(r); ok && r.URL.Path != "/provider/v1/auth/logout" {
		if err := h.svc.requireOperator(op); err != nil {
			writeProviderError(w, err)
			return
		}
	}
	if h.isMutation(r) {
		// Entering a work session sets cookies, which a stored receipt cannot replay.
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/enter") && strings.Contains(r.URL.Path, "/work-sessions/") &&
			h.svc.license.Mode(license.FeatureProviderPlane) != license.ModeReadOnly {
			h.enterWorkSession(w, r)
			return
		}
		// Authentication runs before idempotency validation so an anonymous
		// caller receives 401, not details about a missing/reused mutation key.
		op, ok := h.operatorForMutation(r)
		if !ok {
			writeProviderError(w, ErrProviderUnauthenticated)
			return
		}
		if op.Session != "" && !validProviderSessionCSRF(r) {
			writeProviderError(w, ErrForbidden)
			return
		}
		// Durable idempotency returns stored bytes without invoking the service.
		// Apply the current entitlement before that shortcut, including for an
		// exact replay of a previously successful customer-data result. Logout
		// remains available so an operator can clear a browser session.
		if r.URL.Path != "/provider/v1/auth/logout" && !takesAccessAway(r) && h.svc.license.Mode(license.FeatureProviderPlane) == license.ModeReadOnly {
			writeProviderError(w, ErrReadOnly)
			return
		}
		if h.idem != nil {
			h.serveIdempotentMutation(w, r)
			return
		}
		h.serve(w, r)
		return
	}
	h.serve(w, r)
}

// serveIdentityRoute handles routes whose authentication model is not the
// normal Provider operator credential: SAML bootstrap is public, and SCIM uses
// its own file-backed bearer. Returning true means the request was consumed.
func (h *handler) serveIdentityRoute(w http.ResponseWriter, r *http.Request) bool {
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/provider/v1/openapi.json":
		writeJSON(w, http.StatusOK, providerOpenAPIDocument(h.saml != nil, h.scim != nil))
		return true
	case r.Method == http.MethodGet && r.URL.Path == "/provider/v1/auth/methods":
		writeJSON(w, http.StatusOK, map[string]any{"methods": providerAuthMethods(h.svc.authenticator)})
		return true
	case r.Method == http.MethodGet && r.URL.Path == "/provider/v1/auth/session":
		operator, ok := h.operatorFromRequest(r)
		if !ok {
			writeProviderError(w, ErrProviderUnauthenticated)
		} else {
			writeJSON(w, http.StatusOK, struct {
				Operator
				Authority ConsoleAuthority `json:"authority"`
			}{Operator: operator, Authority: h.svc.consoleAuthority(r.Context(), operator)})
		}
		return true
	case r.Method == http.MethodGet && (r.URL.Path == "/provider/v1/auth/oidc/login" || r.URL.Path == "/provider/v1/auth/oidc/callback"):
		switch {
		case h.oidcLogin == nil:
			http.NotFound(w, r)
		case strings.HasSuffix(r.URL.Path, "/login"):
			h.oidcLogin.ServeLogin(w, r)
		default:
			h.oidcLogin.ServeCallback(w, r)
		}
		return true
	case r.Method == http.MethodPost && r.URL.Path == "/provider/v1/auth/oidc/back-channel-logout":
		if h.oidcLogin == nil {
			http.NotFound(w, r)
		} else {
			h.backChannelLogout(w, r)
		}
		return true
	case r.Method == http.MethodGet && r.URL.Path == "/provider/v1/auth/saml/login":
		if h.saml == nil {
			http.NotFound(w, r)
		} else {
			h.saml.ServeLogin(w, r)
		}
		return true
	case (r.Method == http.MethodPost || r.Method == http.MethodGet) && r.URL.Path == "/provider/v1/auth/saml/acs":
		if h.saml == nil {
			http.NotFound(w, r)
		} else {
			h.saml.ServeACS(w, r)
		}
		return true
	case r.Method == http.MethodGet && r.URL.Path == "/provider/v1/auth/saml/metadata":
		if h.saml == nil {
			http.NotFound(w, r)
		} else {
			h.saml.ServeMetadata(w, r)
		}
		return true
	case strings.HasPrefix(r.URL.Path, "/provider/scim/v2"):
		if h.scim == nil {
			http.NotFound(w, r)
		} else {
			// The directory handler refuses what adds; what takes away goes through.
			h.scim.ServeHTTP(w, r)
		}
		return true
	default:
		return false
	}
}

func providerAuthMethods(authenticator OperatorAuthenticator) []string {
	methods := []string{}
	var add func(OperatorAuthenticator)
	seen := map[string]bool{}
	add = func(item OperatorAuthenticator) {
		switch typed := item.(type) {
		case *OIDCAuthenticator:
			if !seen["oidc"] {
				seen["oidc"], methods = true, append(methods, "oidc")
			}
		case *SAMLAuthenticator:
			if !seen["saml"] {
				seen["saml"], methods = true, append(methods, "saml")
			}
		case *OIDCLogin:
			if !seen["oidc_login"] {
				seen["oidc_login"], methods = true, append(methods, "oidc_login")
			}
		case AnyAuthenticator:
			for _, child := range typed {
				add(child)
			}
		}
	}
	add(authenticator)
	return methods
}

func validProviderSessionCSRF(r *http.Request) bool {
	if r == nil {
		return false
	}
	cookie, err := r.Cookie(providerCSRFCookie)
	header := strings.TrimSpace(r.Header.Get(providerCSRFHeader))
	return err == nil && cookie.Value != "" && header != "" &&
		crypto.ConstantTimeEqual([]byte(cookie.Value), []byte(header))
}

func (h *handler) serve(w http.ResponseWriter, r *http.Request) {
	if h.svc == nil || h.svc.license.Mode(license.FeatureProviderPlane) == license.ModeOff {
		http.NotFound(w, r)
		return
	}
	if tenantID, name, ok := customerNameRoute(r.URL.EscapedPath()); ok {
		h.serveCustomerNames(w, r, tenantID, name)
		return
	}
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/provider/v1/tenants":
		h.createTenant(w, r)
	case r.Method == http.MethodGet && r.URL.Path == "/provider/v1/tenants":
		h.listTenants(w, r)
	case r.Method == http.MethodGet && r.URL.Path == "/provider/v1/overview":
		h.overview(w, r)
	case r.Method == http.MethodGet && r.URL.Path == "/provider/v1/activity":
		h.listActivity(w, r)
	case r.Method == http.MethodGet && r.URL.Path == "/provider/v1/roles":
		h.listRoles(w, r)
	case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/provider/v1/roles/"):
		h.putRole(w, r)
	case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/provider/v1/roles/"):
		h.deleteRole(w, r)
	case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/provider/v1/operators/") && strings.HasSuffix(r.URL.Path, "/leave"):
		h.operatorLeave(w, r)
	case r.Method == http.MethodGet && r.URL.Path == "/provider/v1/directory/readiness":
		h.getDirectoryReadiness(w, r)
	case r.Method == http.MethodGet && r.URL.Path == "/provider/v1/operators":
		h.listOperatorAccess(w, r)
	case r.Method == http.MethodGet && r.URL.Path == "/provider/v1/access/customers":
		h.listAccessCustomers(w, r)
	case r.Method == http.MethodGet && r.URL.Path == "/provider/v1/evidence/verification-keys":
		h.serveEvidenceVerificationKeys(w, r)
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/provider/v1/tenants/") && strings.HasSuffix(r.URL.Path, "/erasure-receipt"):
		h.erasureReceipt(w, r)
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/provider/v1/tenants/") && strings.HasSuffix(r.URL.Path, "/health"):
		h.serveTenantHealth(w, r)
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/provider/v1/tenants/") && strings.HasSuffix(r.URL.Path, "/isolation"):
		h.serveTenantIsolation(w, r)
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/provider/v1/tenants/") && strings.HasSuffix(r.URL.Path, "/breakglass"):
		h.listBreakGlassGrants(w, r)
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/provider/v1/tenants/") && strings.HasSuffix(r.URL.Path, "/usage-evidence"):
		h.serveUsageEvidence(w, r)
	case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/provider/v1/operators/") && strings.HasSuffix(r.URL.Path, "/delegations"):
		h.grantOperatorAccess(w, r)
	case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/provider/v1/operators/") && strings.HasSuffix(r.URL.Path, "/revocations"):
		h.revokeOperatorAccess(w, r)
	case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/provider/v1/operators/") && strings.HasSuffix(r.URL.Path, "/role"):
		h.setOperatorRole(w, r)
	case r.Method == http.MethodPost && r.URL.Path == "/provider/v1/auth/logout":
		h.logout(w, r)
	case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/provider/v1/tenants/") && strings.HasSuffix(r.URL.Path, "/work-sessions"):
		h.openWorkSession(w, r)
	case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/provider/v1/tenants/") && strings.HasSuffix(r.URL.Path, "/suspend"):
		h.updateTenant(w, r, TenantSuspended, "/suspend")
	case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/provider/v1/tenants/") && strings.HasSuffix(r.URL.Path, "/resume"):
		h.updateTenant(w, r, TenantActive, "/resume")
	case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/provider/v1/tenants/") && strings.HasSuffix(r.URL.Path, "/offboard"):
		h.updateTenant(w, r, TenantOffboarded, "/offboard")
	case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/provider/v1/tenants/") && strings.HasSuffix(r.URL.Path, "/quota"):
		h.setQuota(w, r)
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/provider/v1/tenants/") && strings.HasSuffix(r.URL.Path, "/quota"):
		h.getQuota(w, r)
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/provider/v1/tenants/") && strings.HasSuffix(r.URL.Path, "/billing-companies"):
		h.listBillingCompanies(w, r)
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/provider/v1/tenants/") && strings.HasSuffix(r.URL.Path, "/billing-sync"):
		h.listBillingSyncPushes(w, r)
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/provider/v1/tenants/") && strings.HasSuffix(r.URL.Path, "/psa-tickets"):
		h.listPSATickets(w, r)
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/provider/v1/tenants/") && strings.HasSuffix(r.URL.Path, "/rmm-devices"):
		h.listRMMDevices(w, r)
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/provider/v1/tenants/") && strings.HasSuffix(r.URL.Path, "/doc-records"):
		h.listDocRecords(w, r)
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/provider/v1/tenants/") && strings.HasSuffix(r.URL.Path, "/uncertain-deliveries"):
		h.listUncertainDeliveries(w, r)
	case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/provider/v1/tenants/") &&
		strings.Contains(r.URL.Path, "/uncertain-deliveries/") && strings.HasSuffix(r.URL.Path, "/release"):
		h.releaseUncertainDelivery(w, r)
	case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/provider/v1/tenants/") &&
		strings.Contains(r.URL.Path, "/rmm-devices/") && strings.HasSuffix(r.URL.Path, "/actions"):
		h.requestRMMAction(w, r)
	case (r.Method == http.MethodPut || r.Method == http.MethodDelete) && strings.HasPrefix(r.URL.Path, "/provider/v1/tenants/") &&
		strings.Contains(r.URL.Path, "/billing-companies/"):
		h.writeBillingCompany(w, r)
	case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/provider/v1/tenants/") && strings.HasSuffix(r.URL.Path, "/brand"):
		h.setBrand(w, r)
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/provider/v1/tenants/") && strings.HasSuffix(r.URL.Path, "/brand"):
		h.getBrand(w, r)
	case r.Method == http.MethodPost && r.URL.Path == "/provider/v1/templates":
		h.recordTemplate(w, r)
	case r.Method == http.MethodGet && r.URL.Path == "/provider/v1/templates":
		h.listTemplates(w, r)
	case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/provider/v1/templates/") && strings.HasSuffix(r.URL.Path, "/rollout/preview"):
		h.templateRollout(w, r, true)
	case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/provider/v1/templates/") && strings.HasSuffix(r.URL.Path, "/rollout"):
		h.templateRollout(w, r, false)
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/provider/v1/templates/"):
		h.getTemplate(w, r)
	case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/provider/v1/tenants/") && strings.HasSuffix(r.URL.Path, "/template"):
		h.applyTemplate(w, r)
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/provider/v1/tenants/") && strings.HasSuffix(r.URL.Path, "/template-drift"):
		h.templateDrift(w, r)
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/provider/v1/tenants/") && strings.HasSuffix(r.URL.Path, "/assurance-reports"):
		h.listAssuranceReports(w, r)
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/provider/v1/tenants/") && strings.Contains(r.URL.Path, "/assurance-reports/"):
		h.getAssuranceReport(w, r)
	case r.Method == http.MethodPost && r.URL.Path == "/provider/v1/isolation-drill":
		h.runIsolationDrill(w, r)
	case isTakeOnRoute(r.URL.Path):
		tenantID, part, rest, _ := takeOnRoute(r.URL.Path)
		h.serveTakeOn(w, r, tenantID, part, rest)
	case r.Method == http.MethodPost && r.URL.Path == "/provider/v1/breakglass":
		h.requestBreakGlass(w, r)
	case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/provider/v1/breakglass/") && strings.HasSuffix(r.URL.Path, "/consent"):
		h.consentBreakGlass(w, r)
	case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/provider/v1/breakglass/") && strings.HasSuffix(r.URL.Path, "/results"):
		h.breakGlassResults(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (h *handler) listActivity(w http.ResponseWriter, r *http.Request) {
	op, ok := h.operatorFromRequest(r)
	if !ok {
		writeProviderError(w, ErrProviderUnauthenticated)
		return
	}
	limit := defaultProviderActivityLimit
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed <= 0 {
			writeProviderError(w, operatorInput(errors.New("provider: activity limit must be a positive integer")))
			return
		}
		limit = parsed
	}
	var before uint64
	if raw := strings.TrimSpace(r.URL.Query().Get("cursor")); raw != "" {
		parsed, err := strconv.ParseUint(raw, 10, 64)
		if err != nil || parsed == 0 {
			writeProviderError(w, operatorInput(errors.New("provider: activity cursor is not one this server issued")))
			return
		}
		before = parsed
	}
	items, more, err := h.svc.ListActivity(r.Context(), op, limit, before)
	if err != nil {
		writeProviderError(w, err)
		return
	}
	next := ""
	if more && len(items) > 0 {
		next = strconv.FormatUint(items[len(items)-1].Sequence, 10)
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "next_cursor": next})
}

func (h *handler) isMutation(r *http.Request) bool {
	if r == nil {
		return false
	}
	// C0220: every state-changing method takes the session CSRF proof, the
	// read-only gate and durable idempotency; DELETE and PATCH used to bypass it.
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return false
	}
	return true
}

const maxProviderMutationBody = 2 << 20

type cachedProviderResponse struct {
	Status int         `json:"status"`
	Header http.Header `json:"header,omitempty"`
	Body   []byte      `json:"body,omitempty"`
}

type providerResponseCapture struct {
	header http.Header
	status int
	body   bytes.Buffer
	err    error
}

func newProviderResponseCapture() *providerResponseCapture {
	return &providerResponseCapture{header: make(http.Header)}
}

func (c *providerResponseCapture) Header() http.Header { return c.header }

func (c *providerResponseCapture) WriteHeader(status int) {
	if c.status == 0 {
		c.status = status
	}
}

func (c *providerResponseCapture) Write(body []byte) (int, error) {
	if c.status == 0 {
		c.status = http.StatusOK
	}
	return c.body.Write(body)
}

func (h *handler) serveIdempotentMutation(w http.ResponseWriter, r *http.Request) {
	key := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	if key == "" {
		writeProviderError(w, operatorInput(errors.New("provider: Idempotency-Key header is required for mutations")))
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxProviderMutationBody+1))
	if err != nil {
		writeProviderError(w, err)
		return
	}
	if len(body) > maxProviderMutationBody {
		writeProviderError(w, operatorInput(errors.New("provider: mutation body exceeds 2 MiB")))
		return
	}
	if err := inputtext.OneSpelling(body); errors.Is(err, inputtext.ErrSecondSpelling) {
		writeProviderError(w, operatorInput(fmt.Errorf("provider: %w", err)))
		return
	}
	op, ok := h.operatorForMutation(r)
	if !ok {
		writeProviderError(w, ErrProviderUnauthenticated)
		return
	}
	bindingMaterial, err := json.Marshal(struct {
		OperatorID string `json:"operator_id"`
		Method     string `json:"method"`
		Path       string `json:"path"`
		Body       []byte `json:"body"`
	}{OperatorID: op.ID, Method: r.Method, Path: r.URL.Path, Body: body})
	if err != nil {
		writeProviderError(w, err)
		return
	}
	binding := "sha256:" + crypto.SHA256Hex(bindingMaterial)
	ctx := ContextWithMutationKey(r.Context(), key)
	ctx = contextWithMutationBinding(ctx, binding)
	idempotencyTenant := h.mutationTenant(r, body)
	named := idempotencyTenant
	receiptKey := key
	if r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/provider/v1/tenants/") && strings.HasSuffix(r.URL.Path, "/offboard") {
		// Offboarding erases customer-scoped idempotency rows. Keep its HTTP
		// receipt in the fixed Provider partition, namespaced by customer and
		// raw key. The immutable event receiver still gets the original key.
		// Never borrow an old customer-scoped status-only response as proof of
		// a new durable erase; this versioned namespace starts independently.
		receiptKey = "provider.offboard.result.v1/" + crypto.SHA256Hex([]byte(idempotencyTenant+"\x00"+key))
		idempotencyTenant = corestore.ZeroUUID
	}
	// C0038/C0228: the named tenant must be a UUID, and the operator must hold some
	// authority over it, BEFORE any idempotency row is bound in that tenant's
	// partition. Offboarding keeps its receipt in the Provider partition (its
	// delegation is revoked by the erase, and a completed erase must still replay), so
	// only the identifier is checked for it.
	if err := h.admitIdempotencyTenant(r, op, named, idempotencyTenant == corestore.ZeroUUID); err != nil {
		writeProviderError(w, err)
		return
	}
	// A key binds its FIRST outcome, refusals included, so an operator who fixes
	// the cause and retries with the same key gets the recorded refusal back.
	// Say so: a replayed answer carries Idempotent-Replayed so the operator knows
	// to retry with a new key instead of re-checking the fix.
	executed := false
	encoded, err := h.idem.DoDurableEffectBound(ctx, idempotencyTenant, receiptKey, binding,
		func(runCtx context.Context) ([]byte, error) {
			executed = true
			request := r.Clone(runCtx)
			request.Body = io.NopCloser(bytes.NewReader(body))
			capture := newProviderResponseCapture()
			h.serve(capture, request)
			status := capture.status
			if status == 0 {
				status = http.StatusOK
			}
			if errors.Is(capture.err, corestore.ErrTenantOutcomeUncertain) {
				// Not cached: the refusal lasts until an operator resolves the
				// uncertain delivery, and the same key must then be able to run.
				return nil, capture.err
			}
			if status >= http.StatusInternalServerError {
				if errors.Is(capture.err, corestore.ErrTenantServiceBusy) || errors.Is(capture.err, corestore.ErrDatastoreBusy) {
					return nil, capture.err
				}
				return nil, fmt.Errorf("%w: handler returned %d: %s", ErrMutationPersistence,
					status, strings.TrimSpace(capture.body.String()))
			}
			return json.Marshal(cachedProviderResponse{
				Status: status, Header: capture.header.Clone(), Body: append([]byte(nil), capture.body.Bytes()...),
			})
		})
	if err != nil {
		writeProviderError(w, err)
		return
	}
	var response cachedProviderResponse
	if err := json.Unmarshal(encoded, &response); err != nil {
		writeProviderError(w, fmt.Errorf("provider: decode idempotent response: %w", err))
		return
	}
	// A stored result is not a permanent grant to read customer data. Preserve
	// the original outcome/key binding, but recheck current authority before
	// releasing a successful emergency snapshot. Refusal replays remain intact.
	if !executed && response.Status == http.StatusOK &&
		strings.HasPrefix(r.URL.Path, "/provider/v1/breakglass/") && strings.HasSuffix(r.URL.Path, "/results") {
		grantID := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/provider/v1/breakglass/"), "/results")
		if _, err := h.svc.authorizeBreakGlassResults(r.Context(), op, grantID); err != nil {
			writeProviderError(w, err)
			return
		}
	}
	for name, values := range response.Header {
		for _, value := range values {
			w.Header().Add(name, value)
		}
	}
	if !executed {
		w.Header().Set("Idempotent-Replayed", "true")
	}
	if response.Status == 0 {
		response.Status = http.StatusOK
	}
	w.WriteHeader(response.Status)
	_, _ = w.Write(response.Body)
}

// ErrCustomerIdentifierInvalid reports a customer identifier that is not a UUID.
var ErrCustomerIdentifierInvalid = errors.New("provider: the customer identifier must be a UUID")

// admitIdempotencyTenant refuses, before a durable receipt is bound, a mutation that
// names a tenant partition the operator has no standing in (C0038) and a tenant
// identifier that is not a UUID (C0228). The Provider partition itself needs no check.
// Operator-administration routes need the operators:admin permission and a registered
// customer; every other customer route needs a delegation on the customer. The
// per-operation authorization still runs inside the service.
func (h *handler) admitIdempotencyTenant(r *http.Request, op Operator, tenant string, partitionIsProvider bool) error {
	if tenant == corestore.ZeroUUID {
		return nil
	}
	if _, err := uuid.Parse(tenant); err != nil {
		return ErrCustomerIdentifierInvalid
	}
	if partitionIsProvider {
		return nil
	}
	if h.svc == nil {
		return ErrForbidden
	}
	ctx := r.Context()
	if strings.HasPrefix(strings.TrimPrefix(r.URL.Path, "/provider/v1/"), "operators/") {
		allowed := h.svc.requirePermission
		if takesAccessAway(r) {
			allowed = h.svc.removalPermission
		}
		if err := allowed(ctx, op, PermOperatorsAdmin); err != nil {
			return err
		}
		if _, err := h.svc.store.Tenant(ctx, tenant); err != nil {
			return ErrForbidden
		}
		return nil
	}
	if h.svc.delegations == nil {
		return ErrForbidden
	}
	set, err := h.svc.delegations.Delegations(ctx)
	if err != nil || !set.DelegatedAny(op, tenant) {
		return ErrForbidden
	}
	return nil
}

func (h *handler) mutationTenant(r *http.Request, body []byte) string {
	path := strings.TrimPrefix(r.URL.Path, "/provider/v1/")
	if strings.HasPrefix(path, "tenants/") {
		customer := strings.TrimPrefix(path, "tenants/")
		if slash := strings.IndexByte(customer, '/'); slash >= 0 {
			customer = customer[:slash]
		}
		if strings.TrimSpace(customer) != "" {
			return customer
		}
	}
	if strings.HasPrefix(path, "operators/") {
		var request struct {
			CustomerID string `json:"customer_id"`
		}
		if json.Unmarshal(body, &request) == nil && strings.TrimSpace(request.CustomerID) != "" {
			return strings.TrimSpace(request.CustomerID)
		}
	}
	if path == "tenants" {
		var request ProvisionRequest
		if json.Unmarshal(body, &request) == nil && strings.TrimSpace(request.Slug) != "" {
			return CustomerID(request.Slug)
		}
	}
	if path == "breakglass" || strings.HasSuffix(path, "/consent") {
		var request struct {
			TenantID string `json:"tenant_id"`
		}
		if json.Unmarshal(body, &request) == nil && strings.TrimSpace(request.TenantID) != "" {
			return request.TenantID
		}
	}
	if strings.HasPrefix(path, "breakglass/") && strings.HasSuffix(path, "/results") && h.svc != nil {
		grantID := strings.TrimSuffix(strings.TrimPrefix(path, "breakglass/"), "/results")
		if grant, err := h.svc.store.BreakGlassGrant(r.Context(), grantID); err == nil && grant.TenantID != "" {
			return grant.TenantID
		}
	}
	return corestore.ZeroUUID
}

func (h *handler) listOperatorAccess(w http.ResponseWriter, r *http.Request) {
	op, ok := h.operatorFromRequest(r)
	if !ok {
		writeProviderError(w, ErrProviderUnauthenticated)
		return
	}
	items, err := h.svc.ListOperatorAccess(r.Context(), op)
	if err != nil {
		writeProviderError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"operators": items})
}

func (h *handler) listAccessCustomers(w http.ResponseWriter, r *http.Request) {
	op, ok := h.operatorFromRequest(r)
	if !ok {
		writeProviderError(w, ErrProviderUnauthenticated)
		return
	}
	tenants, err := h.svc.ListAccessCustomers(r.Context(), op)
	if err != nil {
		writeProviderError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"tenants": tenants})
}

type providerDelegationRequest struct {
	CustomerID string      `json:"customer_id"`
	Operations []Operation `json:"operations"`
	ExpiresAt  string      `json:"expires_at,omitempty"`
	Reason     string      `json:"reason,omitempty"`
}

func (h *handler) grantOperatorAccess(w http.ResponseWriter, r *http.Request) {
	op, ok := h.operatorFromRequest(r)
	if !ok {
		writeProviderError(w, ErrProviderUnauthenticated)
		return
	}
	r, ok = h.withMutationKey(w, r)
	if !ok {
		return
	}
	operatorID := providerOperatorPathID(r.URL.Path, "/delegations")
	var body providerDelegationRequest
	if err := decodeProviderBody(r, &body); err != nil {
		writeProviderError(w, operatorInput(err))
		return
	}
	var expiresAt time.Time
	if strings.TrimSpace(body.ExpiresAt) != "" {
		parsed, err := time.Parse(time.RFC3339, strings.TrimSpace(body.ExpiresAt))
		if err != nil {
			writeProviderError(w, operatorInput(errors.New("provider: expires_at must be RFC3339")))
			return
		}
		expiresAt = parsed
	}
	access, err := h.svc.GrantDelegations(r.Context(), op, operatorID, body.CustomerID, body.Operations, expiresAt)
	if err != nil {
		writeProviderError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, access)
}

func (h *handler) revokeOperatorAccess(w http.ResponseWriter, r *http.Request) {
	op, ok := h.operatorFromRequest(r)
	if !ok {
		writeProviderError(w, ErrProviderUnauthenticated)
		return
	}
	r, ok = h.withMutationKey(w, r)
	if !ok {
		return
	}
	operatorID := providerOperatorPathID(r.URL.Path, "/revocations")
	var body providerDelegationRequest
	if err := decodeProviderBody(r, &body); err != nil {
		writeProviderError(w, operatorInput(err))
		return
	}
	access, err := h.svc.RevokeDelegations(r.Context(), op, operatorID, body.CustomerID, body.Operations, body.Reason)
	if err != nil {
		writeProviderError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, access)
}

func providerOperatorPathID(path, suffix string) string {
	return strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(path, "/provider/v1/operators/"), suffix))
}

func (h *handler) setOperatorRole(w http.ResponseWriter, r *http.Request) {
	op, ok := h.operatorFromRequest(r)
	if !ok {
		writeProviderError(w, ErrProviderUnauthenticated)
		return
	}
	r, ok = h.withMutationKey(w, r)
	if !ok {
		return
	}
	var body struct {
		Role OperatorRole `json:"role"`
	}
	if err := decodeProviderBody(r, &body); err != nil {
		writeProviderError(w, operatorInput(err))
		return
	}
	access, err := h.svc.SetOperatorRole(r.Context(), op, providerOperatorPathID(r.URL.Path, "/role"), body.Role)
	if err != nil {
		writeProviderError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, access)
}

func (h *handler) logout(w http.ResponseWriter, r *http.Request) {
	op, ok := h.operatorFromRequest(r)
	if !ok {
		writeProviderError(w, ErrProviderUnauthenticated)
		return
	}
	_, ok = h.withMutationKey(w, r)
	if !ok {
		return
	}
	if op.Session != "" {
		var err error
		switch {
		case h.oidcLogin.holdsSession(r):
			err = h.oidcLogin.RevokeSession(r.Context(), w, op.Session)
		case h.saml != nil:
			err = h.saml.RevokeSession(r.Context(), w, op.Session)
		default:
			err = errors.New("provider: session authenticator is not configured")
		}
		if err != nil {
			writeProviderError(w, err)
			return
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *handler) createTenant(w http.ResponseWriter, r *http.Request) {
	op, ok := h.operatorFromRequest(r)
	if !ok {
		writeProviderError(w, ErrProviderUnauthenticated)
		return
	}
	r, ok = h.withMutationKey(w, r)
	if !ok {
		return
	}
	var req ProvisionRequest
	if err := decodeProviderBody(r, &req); err != nil {
		writeProviderError(w, operatorInput(err))
		return
	}
	tenant, err := h.svc.Provision(r.Context(), op, req)
	if err != nil {
		writeProviderError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, tenant)
}

func (h *handler) listTenants(w http.ResponseWriter, r *http.Request) {
	op, ok := h.operatorFromRequest(r)
	if !ok {
		writeProviderError(w, ErrProviderUnauthenticated)
		return
	}
	tenants, err := h.svc.ListTenants(r.Context(), op)
	if err != nil {
		writeProviderError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"tenants": tenants})
}

// overview answers for every customer that the operator may read, as JSON or,
// with format=csv, as a file for a spreadsheet.
func (h *handler) overview(w http.ResponseWriter, r *http.Request) {
	op, ok := h.operatorFromRequest(r)
	if !ok {
		writeProviderError(w, ErrProviderUnauthenticated)
		return
	}
	values := r.URL.Query()
	format := values.Get("format")
	if format != "" && format != "json" && format != "csv" {
		writeProviderError(w, operatorInput(errors.New("provider: format must be json or csv")))
		return
	}
	lines, err := h.svc.Overview(r.Context(), op, OverviewQuery{Text: values.Get("q"), State: values.Get("state"), Sort: values.Get("sort")})
	if err != nil {
		writeProviderError(w, err)
		return
	}
	if format != "csv" {
		writeJSON(w, http.StatusOK, map[string]any{"customers": lines})
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="customers.csv"`)
	_ = writeOverviewCSV(w, lines)
}

func (h *handler) erasureReceipt(w http.ResponseWriter, r *http.Request) {
	op, ok := h.operatorFromRequest(r)
	if !ok {
		writeProviderError(w, ErrProviderUnauthenticated)
		return
	}
	customerID, ok := providerTenantPathID(r.URL.Path, "/erasure-receipt")
	if !ok {
		writeProviderError(w, operatorInput(errors.New("provider: the receipt path must name exactly one customer")))
		return
	}
	receipt, err := h.svc.ErasureReceipt(r.Context(), op, customerID)
	if err != nil {
		writeProviderError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, receipt)
}

func (h *handler) runIsolationDrill(w http.ResponseWriter, r *http.Request) {
	op, ok := h.operatorFromRequest(r)
	if !ok {
		writeProviderError(w, ErrProviderUnauthenticated)
		return
	}
	r, ok = h.withMutationKey(w, r)
	if !ok {
		return
	}
	report, err := h.svc.RunIsolationDrill(r.Context(), op)
	if err != nil {
		writeProviderError(w, err)
		return
	}
	// A drill that RAN and found isolation broken is a successful request with a
	// failing result, not an HTTP error: the operator asked for the truth and
	// got it. The body carries pass/fail; the status is 200 either way.
	writeJSON(w, http.StatusOK, report)
}

func (h *handler) updateTenant(w http.ResponseWriter, r *http.Request, status TenantStatus, suffix string) {
	op, ok := h.operatorFromRequest(r)
	if !ok {
		writeProviderError(w, ErrProviderUnauthenticated)
		return
	}
	r, ok = h.withMutationKey(w, r)
	if !ok {
		return
	}
	tenantID := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/provider/v1/tenants/"), suffix)
	var err error
	switch status {
	case TenantActive:
		err = h.svc.Resume(r.Context(), op, tenantID)
	case TenantSuspended:
		err = h.svc.Suspend(r.Context(), op, tenantID)
	case TenantOffboarded:
		var input struct {
			RequestEventID string `json:"request_event_id"`
		}
		decoder := json.NewDecoder(r.Body)
		decoder.DisallowUnknownFields()
		if decodeErr := decoder.Decode(&input); decodeErr != nil && !errors.Is(decodeErr, io.EOF) {
			writeProviderError(w, operatorInput(decodeErr))
			return
		}
		var trailing any
		if decodeErr := decoder.Decode(&trailing); !errors.Is(decodeErr, io.EOF) {
			writeProviderError(w, operatorInput(errors.New("provider: offboard expects one JSON object")))
			return
		}
		if input.RequestEventID != "" {
			err = h.svc.ContinueOffboard(r.Context(), op, tenantID, input.RequestEventID)
		} else {
			err = h.svc.Offboard(r.Context(), op, tenantID)
		}
	default:
		err = ErrForbidden
	}
	if err != nil {
		writeProviderError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *handler) setQuota(w http.ResponseWriter, r *http.Request) {
	op, ok := h.operatorFromRequest(r)
	if !ok {
		writeProviderError(w, ErrProviderUnauthenticated)
		return
	}
	r, ok = h.withMutationKey(w, r)
	if !ok {
		return
	}
	customerID := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/provider/v1/tenants/"), "/quota")
	// max_tenants was historically accepted but can never cap a single
	// customer's tenant count. Reject it, including explicit null, instead
	// of recording a quota the Provider cannot enforce.
	var input struct {
		TenantID              string          `json:"tenant_id"`
		MaxAgents             *int            `json:"max_agents"`
		MaxTenants            json.RawMessage `json:"max_tenants"`
		MaxCertificatesStored *int            `json:"max_certificates_stored"`
		MaxSecretsStored      *int            `json:"max_secrets_stored"`
		UpdatedBy             string          `json:"updated_by"`
	}
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil {
		writeProviderError(w, operatorInput(err))
		return
	}
	if len(input.MaxTenants) != 0 {
		writeProviderError(w, operatorInput(errors.New("max_tenants is not a per-customer quota; the licensed managed-customer band is enforced when provisioning customers")))
		return
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		writeProviderError(w, operatorInput(errors.New("quota request must contain exactly one JSON object")))
		return
	}
	q := billing.Quota{MaxAgents: input.MaxAgents, MaxCertificatesStored: input.MaxCertificatesStored,
		MaxSecretsStored: input.MaxSecretsStored}
	if err := h.svc.SetTenantQuota(r.Context(), op, customerID, q); err != nil {
		writeProviderError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *handler) setBrand(w http.ResponseWriter, r *http.Request) {
	op, ok := h.operatorFromRequest(r)
	if !ok {
		writeProviderError(w, ErrProviderUnauthenticated)
		return
	}
	expectedRevision, err := parseBrandIfMatch(r.Header.Get("If-Match"))
	if err != nil {
		_ = problem.New(http.StatusPreconditionRequired, "Read this customer's current brand and send its exact ETag in If-Match before saving.").
			WithType("urn:trstctl:provider:brand_revision_required").
			WithExtension("code", "brand_revision_required").Write(w)
		return
	}
	r, ok = h.withMutationKey(w, r)
	if !ok {
		return
	}
	customerID := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/provider/v1/tenants/"), "/brand")
	var body struct {
		ProductName    string            `json:"product_name"`
		LogoDataURI    string            `json:"logo_data_uri"`
		LoginMessage   string            `json:"login_message"`
		EmailFromName  string            `json:"email_from_name"`
		EmailFooter    string            `json:"email_footer"`
		CustomDomain   string            `json:"custom_domain"`
		TokenOverrides map[string]string `json:"token_overrides"`
	}
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&body); err != nil {
		writeProviderError(w, operatorInput(brandBodyError(err)))
		return
	}
	if err := h.svc.SetTenantBrand(r.Context(), op, customerID, TenantBrand{
		ProductName:    body.ProductName,
		LogoDataURI:    body.LogoDataURI,
		LoginMessage:   body.LoginMessage,
		EmailFromName:  body.EmailFromName,
		EmailFooter:    body.EmailFooter,
		CustomDomain:   body.CustomDomain,
		TokenOverrides: body.TokenOverrides,
	}, expectedRevision); err != nil {
		writeProviderError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// brandBodyError names the brand document's fields when a write sends one it
// does not have, instead of saving the rest and dropping it silently.
// "Powered by trstctl" is not among them (MSP-1): it shows beside every
// white-label brand, so no brand document can turn it off.
func brandBodyError(err error) error {
	field, ok := strings.CutPrefix(err.Error(), "json: unknown field ")
	if !ok {
		return err
	}
	return fmt.Errorf("the brand document has no field %s. Its fields are product_name, logo_data_uri, login_message, "+
		"email_from_name, email_footer, custom_domain and token_overrides; \"Powered by trstctl\" shows beside every "+
		"white-label brand and is not a brand setting", field)
}

func parseBrandIfMatch(header string) (string, error) {
	if len(header) > 130 {
		return "", operatorInput(errors.New("brand revision too long"))
	}
	revision, err := strconv.Unquote(strings.TrimSpace(header))
	if err != nil || revision == "" || strings.ContainsAny(revision, "\r\n\x00") {
		return "", operatorInput(errors.New("brand revision must be one strong ETag"))
	}
	return revision, nil
}

func (h *handler) getBrand(w http.ResponseWriter, r *http.Request) {
	op, ok := h.operatorFromRequest(r)
	if !ok {
		writeProviderError(w, ErrProviderUnauthenticated)
		return
	}
	customerID := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/provider/v1/tenants/"), "/brand")
	brand, err := h.svc.GetTenantBrand(r.Context(), op, customerID)
	if err != nil {
		writeProviderError(w, err)
		return
	}
	w.Header().Set("ETag", strconv.Quote(brand.Revision))
	writeJSON(w, http.StatusOK, struct {
		TenantID       string            `json:"tenant_id"`
		ProductName    string            `json:"product_name"`
		LogoDataURI    string            `json:"logo_data_uri"`
		LoginMessage   string            `json:"login_message"`
		EmailFromName  string            `json:"email_from_name"`
		EmailFooter    string            `json:"email_footer"`
		CustomDomain   string            `json:"custom_domain"`
		TokenOverrides map[string]string `json:"token_overrides"`
		Revision       string            `json:"revision"`
	}{brand.TenantID, brand.ProductName, brand.LogoDataURI, brand.LoginMessage,
		brand.EmailFromName, brand.EmailFooter, brand.CustomDomain, brand.TokenOverrides, brand.Revision})
}

func (h *handler) getQuota(w http.ResponseWriter, r *http.Request) {
	op, ok := h.operatorFromRequest(r)
	if !ok {
		writeProviderError(w, ErrProviderUnauthenticated)
		return
	}
	customerID := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/provider/v1/tenants/"), "/quota")
	q, err := h.svc.GetTenantQuota(r.Context(), op, customerID)
	if err != nil {
		writeProviderError(w, err)
		return
	}
	// Keep the historical column for event replay, but do not publish a cap
	// that was never enforced. A customer always contributes one tenant meter.
	q.MaxTenants = nil
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(q)
}

// listBillingCompanies reads a delegated customer's company in each
// configured billing target (MSP-2).
func (h *handler) listBillingCompanies(w http.ResponseWriter, r *http.Request) {
	op, ok := h.operatorFromRequest(r)
	if !ok {
		writeProviderError(w, ErrProviderUnauthenticated)
		return
	}
	customerID := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/provider/v1/tenants/"), "/billing-companies")
	out, err := h.svc.ListTenantBillingCompanies(r.Context(), op, customerID)
	if err != nil {
		writeProviderError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// listBillingSyncPushes reads a delegated customer's recorded usage pushes
// (MSP-2).
func (h *handler) listBillingSyncPushes(w http.ResponseWriter, r *http.Request) {
	op, ok := h.operatorFromRequest(r)
	if !ok {
		writeProviderError(w, ErrProviderUnauthenticated)
		return
	}
	customerID := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/provider/v1/tenants/"), "/billing-sync")
	out, err := h.svc.ListTenantBillingSyncPushes(r.Context(), op, customerID)
	if err != nil {
		writeProviderError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"pushes": out})
}

// listRMMDevices reads a delegated customer's RMM devices (MSP-9).
func (h *handler) listRMMDevices(w http.ResponseWriter, r *http.Request) {
	op, ok := h.operatorFromRequest(r)
	if !ok {
		writeProviderError(w, ErrProviderUnauthenticated)
		return
	}
	customerID := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/provider/v1/tenants/"), "/rmm-devices")
	out, err := h.svc.ListTenantRMMDevices(r.Context(), op, customerID)
	if err != nil {
		writeProviderError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"devices": out})
}

// listDocRecords reads a delegated customer's documentation records
// (MSP-14).
func (h *handler) listDocRecords(w http.ResponseWriter, r *http.Request) {
	op, ok := h.operatorFromRequest(r)
	if !ok {
		writeProviderError(w, ErrProviderUnauthenticated)
		return
	}
	customerID := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/provider/v1/tenants/"), "/doc-records")
	out, err := h.svc.ListTenantDocRecords(r.Context(), op, customerID)
	if err != nil {
		writeProviderError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"records": out})
}

// requestRMMAction asks the RMM to install, upgrade or remove the agent on
// one of a delegated customer's devices (MSP-9).
func (h *handler) requestRMMAction(w http.ResponseWriter, r *http.Request) {
	op, ok := h.operatorFromRequest(r)
	if !ok {
		writeProviderError(w, ErrProviderUnauthenticated)
		return
	}
	rest := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/provider/v1/tenants/"), "/actions")
	customerID, device, found := strings.Cut(rest, "/rmm-devices/")
	targetID, deviceID, split := strings.Cut(device, "/")
	if !found || !split || customerID == "" || targetID == "" || deviceID == "" || strings.Contains(customerID, "/") || strings.Contains(deviceID, "/") {
		http.NotFound(w, r)
		return
	}
	r, ok = h.withMutationKey(w, r)
	if !ok {
		return
	}
	var body struct {
		Action string `json:"action"`
	}
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&body); err != nil {
		writeProviderError(w, operatorInput(err))
		return
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		writeProviderError(w, operatorInput(errors.New("RMM action request must contain exactly one JSON object")))
		return
	}
	id, err := h.svc.RequestTenantRMMAction(r.Context(), op, customerID, targetID, deviceID, body.Action)
	if err != nil {
		writeProviderError(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"request_event_id": id, "action": body.Action, "status": "requested"})
}

// listPSATickets reads a delegated customer's PSA tickets (MSP-3).
func (h *handler) listPSATickets(w http.ResponseWriter, r *http.Request) {
	op, ok := h.operatorFromRequest(r)
	if !ok {
		writeProviderError(w, ErrProviderUnauthenticated)
		return
	}
	customerID := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/provider/v1/tenants/"), "/psa-tickets")
	out, err := h.svc.ListTenantPSATickets(r.Context(), op, customerID)
	if err != nil {
		writeProviderError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"tickets": out})
}

// writeBillingCompany maps (PUT) or unmaps (DELETE) a delegated customer's
// company in one billing target (MSP-2).
func (h *handler) writeBillingCompany(w http.ResponseWriter, r *http.Request) {
	op, ok := h.operatorFromRequest(r)
	if !ok {
		writeProviderError(w, ErrProviderUnauthenticated)
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/provider/v1/tenants/")
	customerID, targetID, found := strings.Cut(rest, "/billing-companies/")
	if !found || customerID == "" || targetID == "" || strings.Contains(targetID, "/") {
		http.NotFound(w, r)
		return
	}
	r, ok = h.withMutationKey(w, r)
	if !ok {
		return
	}
	if r.Method == http.MethodDelete {
		if err := h.svc.ClearTenantBillingCompany(r.Context(), op, customerID, targetID); err != nil {
			writeProviderError(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	var body struct {
		ExternalCompanyID string `json:"external_company_id"`
	}
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&body); err != nil {
		writeProviderError(w, operatorInput(err))
		return
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		writeProviderError(w, operatorInput(errors.New("billing company request must contain exactly one JSON object")))
		return
	}
	if err := h.svc.SetTenantBillingCompany(r.Context(), op, customerID, targetID, body.ExternalCompanyID); err != nil {
		writeProviderError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// serveUsageEvidence bridges the Provider workforce boundary to L2's one
// canonical invoice builder. The order is the security property: authenticate,
// require a real MFA-backed operator, authorize this exact customer + read
// operation, and only then let billing open that customer's RLS transaction.
func (h *handler) serveUsageEvidence(w http.ResponseWriter, r *http.Request) {
	op, ok := h.operatorFromRequest(r)
	if !ok {
		writeProviderError(w, ErrProviderUnauthenticated)
		return
	}
	if h.evidence.Reader == nil {
		http.NotFound(w, r)
		return
	}
	customerID, ok := providerTenantPathID(r.URL.Path, "/usage-evidence")
	if !ok {
		writeProviderError(w, operatorInput(errors.New("provider: usage-evidence path must name exactly one customer")))
		return
	}
	if named := strings.TrimSpace(r.URL.Query().Get("customer_id")); named != "" && named != customerID {
		writeProviderError(w, fmt.Errorf("%w: customer_id cannot redirect evidence away from the authorized path", ErrForbidden))
		return
	}
	if err := h.svc.requireOperator(op); err != nil {
		writeProviderError(w, err)
		return
	}
	if err := h.svc.authorize(r.Context(), op, customerID, OpRead, ClassRead); err != nil {
		writeProviderError(w, err)
		return
	}
	billing.ServeEvidenceForCustomer(w, r, h.evidence, customerID)
}

// serveTenantHealth exposes the narrow DirectTenantSnapshot already owned by
// Service. Service performs the important order: authenticate the Provider
// operator here, require the exact customer OpRead delegation there, and only
// then let PGStore open that customer's forced-RLS certificate transaction.
func (h *handler) serveTenantHealth(w http.ResponseWriter, r *http.Request) {
	op, ok := h.operatorFromRequest(r)
	if !ok {
		writeProviderError(w, ErrProviderUnauthenticated)
		return
	}
	customerID, ok := providerTenantPathID(r.URL.Path, "/health")
	if !ok {
		writeProviderError(w, operatorInput(errors.New("provider: health path must name exactly one customer")))
		return
	}
	snapshot, err := h.svc.DirectTenantSnapshot(r.Context(), op, customerID)
	if err != nil {
		writeProviderError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, snapshot)
}

func providerTenantPathID(path, suffix string) (string, bool) {
	const prefix = "/provider/v1/tenants/"
	if !strings.HasPrefix(path, prefix) || !strings.HasSuffix(path, suffix) {
		return "", false
	}
	id := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(path, prefix), suffix))
	if id == "" || strings.Contains(id, "/") {
		return "", false
	}
	return id, true
}

func (h *handler) serveEvidenceVerificationKeys(w http.ResponseWriter, r *http.Request) {
	op, ok := h.operatorFromRequest(r)
	if !ok {
		writeProviderError(w, ErrProviderUnauthenticated)
		return
	}
	if h.evidence.Reader == nil {
		http.NotFound(w, r)
		return
	}
	if err := h.svc.requireOperator(op); err != nil {
		writeProviderError(w, err)
		return
	}
	if len(h.evidenceVerificationJWKS) == 0 {
		writeProviderError(w, operatorInput(errors.New("provider: invoice evidence verification keys are not attached")))
		return
	}
	w.Header().Set("Content-Type", "application/jwk-set+json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(h.evidenceVerificationJWKS)
}

func (h *handler) requestBreakGlass(w http.ResponseWriter, r *http.Request) {
	op, ok := h.operatorFromRequest(r)
	if !ok {
		writeProviderError(w, ErrProviderUnauthenticated)
		return
	}
	r, ok = h.withMutationKey(w, r)
	if !ok {
		return
	}
	var body struct {
		TenantID string `json:"tenant_id"`
		Reason   string `json:"reason"`
		TTL      string `json:"ttl"`
	}
	if err := decodeProviderBody(r, &body); err != nil {
		writeProviderError(w, operatorInput(err))
		return
	}
	ttl := time.Duration(0)
	if body.TTL != "" {
		parsed, err := time.ParseDuration(body.TTL)
		if err != nil {
			writeProviderError(w, operatorInput(err))
			return
		}
		ttl = parsed
	}
	grant, err := h.svc.RequestBreakGlass(r.Context(), op, BreakGlassRequest{TenantID: body.TenantID, Reason: body.Reason, TTL: ttl})
	if err != nil {
		writeProviderError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, grant)
}

func (h *handler) listBreakGlassGrants(w http.ResponseWriter, r *http.Request) {
	op, ok := h.operatorFromRequest(r)
	if !ok {
		writeProviderError(w, ErrProviderUnauthenticated)
		return
	}
	customerID := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/provider/v1/tenants/"), "/breakglass")
	limit := 25
	if raw := r.URL.Query().Get("limit"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil {
			writeProviderError(w, operatorInput(errors.New("provider: emergency queue limit must be an integer from 1 to 100")))
			return
		}
		limit = parsed
	}
	page, err := h.svc.ListBreakGlassGrants(r.Context(), op, customerID, limit, r.URL.Query().Get("before"))
	if err != nil {
		writeProviderError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, page)
}

// consentBreakGlass records one operator's consent to a break-glass grant.
//
// The consenting subject is the AUTHENTICATED caller, never a field in the
// request body. It used to be the body field, and this handler did not
// authenticate at all — so the operator requesting break-glass supplied
// whatever approver name they liked and consented to their own grant with a
// second call. Two-person control defeated by a JSON string.
//
// A `subject` in the body is now rejected rather than ignored: silently
// discarding it would let a caller keep sending one and believe it had effect,
// and an integration built on that belief looks like it works until the day the
// second person matters.
func (h *handler) consentBreakGlass(w http.ResponseWriter, r *http.Request) {
	op, ok := h.operatorFromRequest(r)
	if !ok {
		writeProviderError(w, ErrProviderUnauthenticated)
		return
	}
	r, ok = h.withMutationKey(w, r)
	if !ok {
		return
	}
	grantID := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/provider/v1/breakglass/"), "/consent")
	var body struct {
		TenantID string `json:"tenant_id"`
		Subject  string `json:"subject"`
		Approve  *bool  `json:"approve"`
	}
	if err := decodeProviderBody(r, &body); err != nil {
		writeProviderError(w, operatorInput(err))
		return
	}
	if strings.TrimSpace(body.Subject) != "" {
		writeProviderError(w, ErrProviderConsentSubjectNotSettable)
		return
	}
	approve := true
	if body.Approve != nil {
		approve = *body.Approve
	}
	grant, err := h.svc.ConsentBreakGlass(r.Context(), op, body.TenantID, grantID, approve)
	if err != nil {
		writeProviderError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, grant)
}

func (h *handler) breakGlassResults(w http.ResponseWriter, r *http.Request) {
	op, ok := h.operatorFromRequest(r)
	if !ok {
		writeProviderError(w, ErrProviderUnauthenticated)
		return
	}
	r, ok = h.withMutationKey(w, r)
	if !ok {
		return
	}
	grantID := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/provider/v1/breakglass/"), "/results")
	snapshot, err := h.svc.BreakGlassResults(r.Context(), op, grantID)
	if err != nil {
		writeProviderError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, snapshot)
}

// withMutationKey runs only after authentication, so an unauthenticated caller
// still receives 401 rather than learning mutation-header validation details.
// The assembled provider plane always has a durable mutation sink and therefore
// requires the key; legacy in-memory unit-service adapters have no event effect
// to key and keep their historical test shape.
func (h *handler) withMutationKey(w http.ResponseWriter, r *http.Request) (*http.Request, bool) {
	if h == nil || h.svc == nil || h.svc.mutations == nil {
		return r, true
	}
	key := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	if key == "" {
		writeProviderError(w, operatorInput(errors.New("provider: Idempotency-Key header is required for mutations")))
		return r, false
	}
	return r.WithContext(ContextWithMutationKey(r.Context(), key)), true
}

// operatorFromRequest authenticates a provider operator, or refuses.
//
// It used to accept "Bearer provider:<id>:<email>" and return
// Operator{Role: OperatorAdmin, MFA: true} — parsing the token for SHAPE and
// verifying nothing. Any caller who knew the format was a provider
// administrator with MFA asserted, and /provider/ is mounted on the root mux
// behind only a bulkhead whenever the provider plane is licensed. Tenant
// create, suspend, offboard and break-glass were all reachable that way.
//
// Now the credential is verified by a configured authenticator or the request
// is refused. A nil authenticator refuses everything: an unconfigured provider
// plane must be closed, not open.
func (h *handler) operatorFromRequest(r *http.Request) (Operator, bool) {
	if h == nil || h.svc == nil || h.svc.authenticator == nil {
		return Operator{}, false
	}
	op, ok := h.svc.authenticator.AuthenticateOperator(r)
	if !ok {
		return Operator{}, false
	}
	// A verifier that returns an operator with no identity is a broken verifier;
	// treat it as a refusal rather than trusting an anonymous admin.
	if strings.TrimSpace(op.ID) == "" {
		return Operator{}, false
	}
	return op, true
}

func (h *handler) operatorForMutation(r *http.Request) (Operator, bool) {
	if op, ok := h.operatorFromRequest(r); ok {
		return op, true
	}
	if h != nil && r != nil && r.Method == http.MethodPost && r.URL.Path == "/provider/v1/auth/logout" {
		if h.oidcLogin.holdsSession(r) {
			return h.oidcLogin.AuthenticateLogout(r)
		}
		if h.saml != nil {
			return h.saml.AuthenticateLogout(r)
		}
	}
	return Operator{}, false
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeProviderError(w http.ResponseWriter, err error) {
	if capture, ok := w.(*providerResponseCapture); ok {
		capture.err = err
	}
	status := http.StatusBadRequest
	code := "bad_request"
	switch {
	case errors.Is(err, corestore.ErrTenantOutcomeUncertain):
		// Needs an operator, like the other state conflicts: 409, no Retry-After.
		status, code = http.StatusConflict, "customer_outcome_uncertain"
	case errors.Is(err, corestore.ErrTenantServiceBusy), errors.Is(err, corestore.ErrDatastoreBusy):
		status, code = http.StatusServiceUnavailable, "customer_work_in_progress"
		w.Header().Set("Retry-After", "1")
	case errors.Is(err, ErrTenantBandExhausted):
		status, code = http.StatusForbidden, CodeTenantBandExhausted
	case errors.Is(err, ErrBreakGlassTenantConsentPending):
		status, code = http.StatusForbidden, "tenant_consent_pending"
	case errors.Is(err, ErrBreakGlassTenantDenied):
		status, code = http.StatusForbidden, "tenant_denied"
	case errors.Is(err, ErrForbidden), errors.Is(err, ErrBreakGlassNotConsented), errors.Is(err, ErrBreakGlassWrongOperator), errors.Is(err, ErrBreakGlassExpired):
		status, code = http.StatusForbidden, "forbidden"
	case errors.Is(err, ErrProviderUnauthenticated):
		status, code = http.StatusUnauthorized, "unauthenticated"
	case errors.Is(err, ErrProviderConsentSubjectNotSettable):
		status, code = http.StatusBadRequest, "consent_subject_not_settable"
	case errors.Is(err, ErrUnlicensed), errors.Is(err, ErrNotFound):
		status, code = http.StatusNotFound, "not_found"
	case errors.Is(err, ErrReadOnly):
		status, code = http.StatusForbidden, "read_only"
	case errors.Is(err, ErrTenantSnapshotUnavailable):
		status, code = http.StatusServiceUnavailable, "customer_health_unavailable"
	case errors.Is(err, tenantnames.ErrTaken):
		status, code = http.StatusConflict, "dns_name_taken"
	case errors.Is(err, tenantnames.ErrUnproven):
		status, code = http.StatusConflict, "dns_name_unproven"
	case errors.Is(err, errDNSNameFixed):
		status, code = http.StatusConflict, "dns_name_fixed"
	case errors.Is(err, errDNSNameUnknown):
		status, code = http.StatusNotFound, "dns_name_unknown"
	case errors.Is(err, ErrTenantStateConflict):
		status, code = http.StatusConflict, "customer_state_conflict"
	case errors.Is(err, ErrOperatorIdentityAmbiguous):
		status, code = http.StatusConflict, "operator_identity_ambiguous"
	case errors.Is(err, ErrRoleBuiltIn):
		status, code = http.StatusConflict, "role_built_in"
	case errors.Is(err, ErrRoleInUse):
		status, code = http.StatusConflict, "role_in_use"
	case errors.Is(err, ErrRoleInvalid), errors.Is(err, ErrRoleUnknown):
		status, code = http.StatusBadRequest, "role_invalid"
	case errors.Is(err, ErrMutationConflict), errors.Is(err, orchestrator.ErrIdempotencyConflict):
		status, code = http.StatusConflict, "idempotency_conflict"
	case errors.Is(err, ErrBrandDomainConflict):
		status, code = http.StatusConflict, "brand_domain_conflict"
	case errors.Is(err, ErrBillingCompanyConflict):
		status, code = http.StatusConflict, "billing_company_conflict"
	case errors.Is(err, ErrBillingTargetUnknown):
		status, code = http.StatusNotFound, "billing_target_unknown"
	case errors.Is(err, ErrUncertainDeliveriesUnavailable):
		status, code = http.StatusServiceUnavailable, "uncertain_deliveries_unavailable"
	case errors.Is(err, orchestrator.ErrUncertainDeliveryLive):
		status, code = http.StatusConflict, "uncertain_delivery_live"
	case errors.Is(err, orchestrator.ErrUncertainDeliveryChanged):
		status, code = http.StatusConflict, "uncertain_delivery_changed"
	case errors.Is(err, corestore.ErrApprovalNotReady), errors.Is(err, corestore.ErrApprovalExpired), errors.Is(err, corestore.ErrApprovalSuperseded),
		errors.Is(err, corestore.ErrApprovalConsumed), errors.Is(err, corestore.ErrApprovalDrifted):
		status, code = http.StatusConflict, "approval_not_usable"
	case errors.Is(err, corestore.ErrApprovalRequestNotFound), errors.Is(err, corestore.ErrApprovalDigestMismatch):
		status, code = http.StatusNotFound, "not_found"
	case errors.Is(err, ErrRMMActionInvalid):
		status, code = http.StatusBadRequest, "rmm_action_invalid"
	case errors.Is(err, ErrRMMActionsUnavailable):
		status, code = http.StatusServiceUnavailable, "rmm_actions_unavailable"
	case errors.Is(err, providerservices.ErrRMMDeviceUnknown):
		status, code = http.StatusNotFound, "rmm_device_unknown"
	case errors.Is(err, providerservices.ErrRMMActionInFlight):
		status, code = http.StatusConflict, "rmm_action_in_flight"
	case errors.Is(err, ErrTemplateInvalid):
		status, code = http.StatusBadRequest, "template_invalid"
	case errors.Is(err, ErrTemplateRolloutStale):
		status, code = http.StatusConflict, "template_rollout_stale"
	case errors.Is(err, api.ErrReportSignerUnavailable):
		status, code = http.StatusServiceUnavailable, "report_signer_unavailable"
	case errors.Is(err, api.ErrReportArchiveUnavailable):
		status, code = http.StatusServiceUnavailable, "report_archive_unavailable"
	case errors.Is(err, ErrBrandRevisionConflict):
		status, code = http.StatusConflict, "brand_revision_conflict"
	case errors.Is(err, orchestrator.ErrInProgress), errors.Is(err, orchestrator.ErrEffectIndeterminate):
		status, code = http.StatusConflict, "idempotency_in_progress"
	case errors.Is(err, ErrMutationPersistence):
		status, code = http.StatusInternalServerError, "mutation_persistence_failed"
	case errors.Is(err, ErrBrandDomainInvalid):
		status, code = http.StatusBadRequest, "brand_domain_invalid"
	case errors.Is(err, ErrBrandDomainReserved):
		status, code = http.StatusBadRequest, "brand_domain_reserved"
	case errors.Is(err, ErrCustomerIdentifierInvalid):
		status, code = http.StatusBadRequest, "customer_identifier_invalid"
	case providerDatabaseError(err), !isOperatorInput(err):
		// C0228: a database or datastore error, or any error not marked as the
		// operator's own input, never reaches the operator as a 400 carrying
		// internal text (table, constraint, SQLSTATE, package wrap).
		status, code = http.StatusInternalServerError, "internal_error"
	}
	detail := err.Error()
	if status == http.StatusInternalServerError {
		slog.Warn("provider request failed", "code", code, "error", err)
		// Projection and database diagnostics belong in server logs. A Provider
		// response must never disclose table names, constraints or credentials.
		detail = "Provider mutation could not be completed; retry the same command with its original idempotency key."
	}
	_ = problem.New(status, detail).
		WithType("urn:trstctl:provider:"+code).
		WithExtension("code", code).
		WithExtension("retry_after_seconds", retryAfterSeconds(err)).
		Write(w)
}

// operatorInputError marks an error whose text is written for the operator: a
// malformed request or a refused field. Only these answer 400 with their text.
type operatorInputError struct{ err error }

func (e operatorInputError) Error() string { return e.err.Error() }
func (e operatorInputError) Unwrap() error { return e.err }

// operatorInput marks err as operator input (C0228).
// decodeProviderBody reads one request and refuses a field that v does not have, so a
// misspelled or invented one never passes without a word.
func decodeProviderBody(r *http.Request, v any) error {
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	return decoder.Decode(v)
}

func operatorInput(err error) error {
	if err == nil {
		return nil
	}
	return operatorInputError{err: err}
}

func isOperatorInput(err error) bool {
	var in operatorInputError
	return errors.As(err, &in)
}

// providerDatabaseError reports whether err carries a PostgreSQL driver error.
func providerDatabaseError(err error) bool {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return true
	}
	if strings.Contains(err.Error(), "SQLSTATE") {
		return true
	}
	// C0228: datastore and network failures wrapped without a SQLSTATE (pool,
	// transaction setup, dial) are internal diagnostics as well.
	var netErr net.Error
	if errors.As(err, &netErr) || errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	// A canceled request, a closed transaction or connection, and a pgx
	// sentinel are internal states too, not operator input (C0228).
	if errors.Is(err, context.Canceled) || errors.Is(err, pgx.ErrNoRows) || errors.Is(err, pgx.ErrTxClosed) ||
		pgconn.Timeout(err) {
		return true
	}
	text := err.Error()
	if strings.HasPrefix(text, "store: ") || strings.HasPrefix(text, "orchestrator: ") {
		return true
	}
	// A datastore error wrapped under this package's own prefix still carries
	// the datastore's text after the colon.
	for _, marker := range []string{": store: ", ": orchestrator: ", "connection refused", "dial tcp", "conn closed",
		"tls: ", "pgx", "SQLSTATE", "violates ", "relation \"", "column \""} {
		if strings.Contains(text, marker) {
			return true
		}
	}
	return false
}

func retryAfterSeconds(err error) int {
	if errors.Is(err, corestore.ErrTenantOutcomeUncertain) {
		return -1 // never clears by waiting; needs an operator
	}
	if errors.Is(err, corestore.ErrTenantServiceBusy) || errors.Is(err, corestore.ErrDatastoreBusy) {
		return 1
	}
	if errors.Is(err, ErrTenantBandExhausted) {
		return 0
	}
	return -1
}

// A90: custom Provider roles.

func (h *handler) listRoles(w http.ResponseWriter, r *http.Request) {
	op, ok := h.operatorFromRequest(r)
	if !ok {
		writeProviderError(w, ErrProviderUnauthenticated)
		return
	}
	catalog, err := h.svc.ListRoles(r.Context(), op)
	if err != nil {
		writeProviderError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, catalog)
}

func (h *handler) putRole(w http.ResponseWriter, r *http.Request) {
	op, ok := h.operatorFromRequest(r)
	if !ok {
		writeProviderError(w, ErrProviderUnauthenticated)
		return
	}
	r, ok = h.withMutationKey(w, r)
	if !ok {
		return
	}
	var body RoleDefinition
	if err := decodeProviderBody(r, &body); err != nil {
		writeProviderError(w, operatorInput(err))
		return
	}
	role, err := h.svc.UpsertRole(r.Context(), op, strings.TrimPrefix(r.URL.Path, "/provider/v1/roles/"), body)
	if err != nil {
		writeProviderError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, role)
}

func (h *handler) deleteRole(w http.ResponseWriter, r *http.Request) {
	op, ok := h.operatorFromRequest(r)
	if !ok {
		writeProviderError(w, ErrProviderUnauthenticated)
		return
	}
	r, ok = h.withMutationKey(w, r)
	if !ok {
		return
	}
	if err := h.svc.DeleteRole(r.Context(), op, strings.TrimPrefix(r.URL.Path, "/provider/v1/roles/")); err != nil {
		writeProviderError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// serveTenantIsolation (A96) answers the assurance console's per-customer
// isolation readout.
func (h *handler) serveTenantIsolation(w http.ResponseWriter, r *http.Request) {
	op, ok := h.operatorFromRequest(r)
	if !ok {
		writeProviderError(w, ErrProviderUnauthenticated)
		return
	}
	customerID, ok := providerTenantPathID(r.URL.Path, "/isolation")
	if !ok {
		writeProviderError(w, operatorInput(errors.New("provider: isolation path must name exactly one customer")))
		return
	}
	isolation, err := h.svc.CustomerIsolation(r.Context(), op, customerID)
	if err != nil {
		writeProviderError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, isolation)
}
