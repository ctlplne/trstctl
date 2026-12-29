// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"trstctl.com/trstctl/internal/dynsecret"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// These tests close the findings of the route smoke run that called every
// served operation once: a client's mistake answered as a generic 500, an
// unconfigured feature answered as a 404, and responses that contradicted the
// published document.

type smokeProblem struct {
	Status int    `json:"status"`
	Detail string `json:"detail"`
	Code   string `json:"code"`
}

func TestFirstTimeOperatorCanRecoverFromRequestErrors(t *testing.T) {
	handler := New(nil, nil, nil)
	for _, tc := range []struct {
		path, language, code, detail string
		status                       int
	}{
		{"/api/v1/identities", "en", "problem.auth.missing_or_invalid_tenant",
			"Sign in to the console or send an API token for your organization using Authorization: Bearer <token>.", http.StatusUnauthorized},
		{"/api/v1/unknown-operation", "en", "problem.resource.not_found",
			"This API path is unavailable. Check the HTTP method and path in /api/v1/openapi.json.", http.StatusNotFound},
		{"/api/v1/unknown-operation", "es", "problem.resource.not_found",
			"Esta ruta de la API no está disponible. Comprueba el método HTTP y la ruta en /api/v1/openapi.json.", http.StatusNotFound},
	} {
		t.Run(tc.language+tc.path, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			req.Header.Set("Accept-Language", tc.language)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			var response smokeProblem
			if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
				t.Fatal(err)
			}
			if rec.Code != tc.status || response.Code != tc.code || response.Detail != tc.detail {
				t.Fatalf("got HTTP %d with %+v", rec.Code, response)
			}
		})
	}
}

func smokeWriteError(t *testing.T, err error) (int, smokeProblem, string) {
	t.Helper()
	rec := httptest.NewRecorder()
	New(nil, nil, nil).writeError(rec, err)
	var p smokeProblem
	if jsonErr := json.Unmarshal(rec.Body.Bytes(), &p); jsonErr != nil {
		t.Fatalf("problem body is not JSON: %v: %s", jsonErr, rec.Body.String())
	}
	return rec.Code, p, rec.Body.String()
}

func TestWriteErrorAnswersNonUUIDInputAsBadRequest(t *testing.T) {
	// The datastore's answer to a non-UUID text in a uuid column, reached by
	// GET /connectors/targets/{id}/impact, POST /identities/{id}/connector-target
	// and POST /revocation/rogue-certificates/takedown before this change.
	pgErr := &pgconn.PgError{Code: "22P02", Message: `invalid input syntax for type uuid: "local-ssh"`}
	code, p, body := smokeWriteError(t, fmt.Errorf("store: get deployment target: %w", pgErr))
	if code != http.StatusBadRequest || p.Code != "invalid_input" || !strings.Contains(p.Detail, "valid UUID") {
		t.Fatalf("22P02 = %d %s; want a 400 invalid_input naming the UUID", code, body)
	}
	for _, leak := range []string{"22P02", "local-ssh", "pg", "invalid input syntax"} {
		if strings.Contains(body, leak) {
			t.Fatalf("problem leaks %q: %s", leak, body)
		}
	}
	other := &pgconn.PgError{Code: "22P02", Message: `invalid input syntax for type integer: "x"`}
	if code, p, _ := smokeWriteError(t, other); code != http.StatusBadRequest || !strings.Contains(p.Detail, "expected format") {
		t.Fatalf("22P02 for another type = %d %q", code, p.Detail)
	}
}

func TestWriteErrorAnswersForeignKeyViolationAsConflict(t *testing.T) {
	pgErr := &pgconn.PgError{Code: "23503", ConstraintName: "identities_tenant_id_owner_id_fkey", TableName: "identities"}
	code, p, body := smokeWriteError(t, errors.Join(errors.New("project"), pgErr))
	if code != http.StatusConflict || p.Code != "referenced_records" {
		t.Fatalf("23503 = %d %s; want 409", code, body)
	}
	for _, leak := range []string{"23503", "fkey", "identities_tenant", "constraint"} {
		if strings.Contains(body, leak) {
			t.Fatalf("problem leaks %q: %s", leak, body)
		}
	}
}

func TestDeleteOwnerWithIdentitiesIsAConflictThatCounts(t *testing.T) {
	err := deleteOwnerError(&orchestrator.OwnerHasIdentitiesError{Identities: 5, Open: 3})
	code, p, body := smokeWriteError(t, err)
	if code != http.StatusConflict || p.Code != "owner_has_identities" || !strings.Contains(p.Detail, "owns 3 identities") {
		t.Fatalf("owner with identities = %d %s", code, body)
	}
	// Retiring the identities does not free the owner, so the answer must not advise it.
	code, p, body = smokeWriteError(t, deleteOwnerError(&orchestrator.OwnerHasIdentitiesError{Identities: 1}))
	if code != http.StatusConflict || p.Code != "owner_has_identities" || !strings.Contains(p.Detail, "history of 1 closed identity") ||
		!strings.Contains(body, `"open_identities":0`) {
		t.Fatalf("owner with closed identities only = %d %s", code, body)
	}
	if got := deleteOwnerError(pgx.ErrNoRows); !errors.Is(got, pgx.ErrNoRows) {
		t.Fatalf("an unrelated error was rewritten: %v", got)
	}
}

func TestEveryRegisteredNotFoundSentinelAnswersAs404(t *testing.T) {
	for _, s := range notFoundSentinels {
		code, p, body := smokeWriteError(t, s.err)
		if code != http.StatusNotFound {
			t.Errorf("%s = %d %s; want 404", s.name, code, body)
			continue
		}
		if p.Detail == "" || strings.Contains(p.Detail, "internal error") {
			t.Errorf("%s detail %q does not name the missing record", s.name, p.Detail)
		}
	}
	// The routes the smoke run named.
	for _, err := range []error{
		store.ErrWorkloadAttesterTrustSourceNotFound, store.ErrMDMSCEPPolicyNotFound,
		ErrACMEDNS01QualificationRunNotFound, store.ErrPAMDiscoveredAccountNotFound,
	} {
		if code, _, body := smokeWriteError(t, err); code != http.StatusNotFound {
			t.Errorf("%v = %d %s; want 404", err, code, body)
		}
	}
	// A wrapper's context is not echoed; the missing record is named.
	_, p, _ := smokeWriteError(t, fmt.Errorf("update source: %w", store.ErrWorkloadAttesterTrustSourceNotFound))
	if p.Detail != "workload attester trust source not found" {
		t.Errorf("detail = %q", p.Detail)
	}
}

// TestNotFoundSentinelsAreRegistered fails when a "no such record" sentinel is
// declared in the store, the orchestrator or this package without an entry in
// notFoundSentinels (so it would answer as a 500 wherever a handler returns it
// unmapped) or a reason in notFoundSentinelExempt.
func TestNotFoundSentinelsAreRegistered(t *testing.T) {
	registered := map[string]bool{}
	for _, s := range notFoundSentinels {
		registered[s.name] = true
	}
	shaped := regexp.MustCompile(`(?i)\b(not found|no such|unknown)\b`)
	for _, dir := range []struct{ path, pkg string }{{"../store", "store"}, {"../orchestrator", "orchestrator"}, {".", "api"}} {
		entries, err := os.ReadDir(dir.path)
		if err != nil {
			t.Fatal(err)
		}
		fset := token.NewFileSet()
		for _, entry := range entries {
			name := entry.Name()
			if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				continue
			}
			file, err := parser.ParseFile(fset, filepath.Join(dir.path, name), nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			for _, decl := range file.Decls {
				gen, ok := decl.(*ast.GenDecl)
				if !ok || gen.Tok != token.VAR {
					continue
				}
				for _, spec := range gen.Specs {
					vs := spec.(*ast.ValueSpec)
					for i, ident := range vs.Names {
						if !strings.HasPrefix(ident.Name, "Err") || i >= len(vs.Values) {
							continue
						}
						call, ok := vs.Values[i].(*ast.CallExpr)
						if !ok || len(call.Args) == 0 {
							continue
						}
						sel, ok := call.Fun.(*ast.SelectorExpr)
						if !ok || sel.Sel.Name != "New" {
							continue
						}
						lit, ok := call.Args[0].(*ast.BasicLit)
						if !ok || lit.Kind != token.STRING {
							continue
						}
						msg, _ := strconv.Unquote(lit.Value)
						if !shaped.MatchString(msg) {
							continue
						}
						qualified := dir.pkg + "." + ident.Name
						if registered[qualified] {
							continue
						}
						if _, exempt := notFoundSentinelExempt[qualified]; exempt {
							continue
						}
						if strings.Contains(strings.ToLower(ident.Name), "notfound") || strings.Contains(strings.ToLower(ident.Name), "unknown") {
							t.Errorf("%s (%q) is a not-found sentinel with no entry in notFoundSentinels", qualified, msg)
						}
					}
				}
			}
		}
	}
	for name, reason := range notFoundSentinelExempt {
		if reason == "" {
			t.Errorf("%s is exempt without a reason", name)
		}
	}
	var _ = dynsecret.ErrLeaseNotFound
}

func TestSlackRoutesAnswerLikeEveryOtherUnconfiguredFeature(t *testing.T) {
	a := New(nil, nil, nil)
	rec := httptest.NewRecorder()
	if a.slackService(rec) {
		t.Fatal("slackService reported a service with none configured")
	}
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("unconfigured Slack = %d %s; want 503", rec.Code, rec.Body.String())
	}
	if got := slackAPIError(ErrSlackNotConfigured); !errors.As(got, new(*apiError)) || got.(*apiError).status != http.StatusServiceUnavailable {
		t.Fatalf("service-level not-configured = %v; want 503", got)
	}
	if got := slackAPIError(ErrSlackNotInstalled); got.(*apiError).status != http.StatusConflict {
		t.Fatalf("not installed = %v; want 409", got)
	}
}

func TestDynamicLeaseWithoutProvidersIsServiceUnavailableNotInternalError(t *testing.T) {
	s := &secretsService{leases: map[string]dynsecret.Lifecycle{}, be: SecretsBackend{
		DynamicLifecycleForTenant: func(string) (dynsecret.Lifecycle, error) {
			return nil, fmt.Errorf("server: durable dynamic-secret lifecycle has no tenant providers: %w", dynsecret.ErrNoProviders)
		},
	}}
	_, err := s.dynamicLeaseEngine("11111111-1111-4111-8111-111111111111")
	code, p, body := smokeWriteError(t, dynamicLeaseError(err))
	if code != http.StatusServiceUnavailable || !strings.Contains(p.Detail, "not configured") {
		t.Fatalf("no providers = %d %s; want a precise 503", code, body)
	}
	if strings.Contains(body, "durable") || strings.Contains(body, "server:") {
		t.Fatalf("problem leaks the server's internal text: %s", body)
	}
}

func TestTenantKeyDomainWithoutADomainIsAPrecondition(t *testing.T) {
	code, p, body := smokeWriteError(t, mapTenantKeyDomainError(fmt.Errorf("seal: %w", store.ErrTenantKeyDomainNotFound)))
	if code != http.StatusConflict || !strings.Contains(p.Detail, "tenant-key-domain/migrate") {
		t.Fatalf("seal without a domain = %d %s; want 409 naming migrate", code, body)
	}
}

func TestHiddenRoutesSayWhichServiceIsNotAttached(t *testing.T) {
	handler := New(nil, nil, nil, WithInsecureHeaderResolver())
	for _, tc := range []struct{ method, path, body, want string }{
		{http.MethodPost, "/api/v1/managed-keys", `{"algorithm":"ECDSA-P256"}`, "Managed HSM or cloud KMS"},
		{http.MethodPost, "/api/v1/managed-keys/rotate", `{}`, "Managed HSM or cloud KMS"},
		{http.MethodGet, "/api/v1/compliance/evidence-packs/soc2", ``, "compliance evidence"},
	} {
		req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
		req.Header.Set("X-Tenant-ID", "11111111-1111-1111-1111-111111111111")
		req.Header.Set("X-Roles", "admin")
		req.Header.Set("Idempotency-Key", "k1")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		var p smokeProblem
		_ = json.Unmarshal(rec.Body.Bytes(), &p)
		if rec.Code != http.StatusNotFound || p.Code != "service_not_attached" || strings.EqualFold(p.Detail, "no such resource") ||
			!strings.Contains(strings.ToLower(p.Detail), strings.ToLower(tc.want)) {
			t.Errorf("%s %s = %d %s; want a 404 that names the missing service (%q)", tc.method, tc.path, rec.Code, rec.Body.String(), tc.want)
		}
	}
	// Signed out, the hidden route is still refused before it says anything.
	req := httptest.NewRequest(http.MethodPost, "/api/v1/managed-keys", strings.NewReader(`{}`))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code == http.StatusNotFound && strings.Contains(rec.Body.String(), "Managed") {
		t.Fatalf("an unauthenticated caller was told which services exist: %s", rec.Body.String())
	}
}

func TestResponsesDoNotAnswerNullForNonNullableFields(t *testing.T) {
	// Optional scalars the document does not list as required are absent, not null.
	for name, v := range map[string]any{
		"identity":      identityResponse{},
		"certificate":   certificateResponse{},
		"discoveryRun":  discoveryRunResponse{},
		"authoritySpec": CASpec{},
		"authority":     CAAuthority{PermittedDNSNames: []string{}, ExtendedKeyUsages: []string{}},
	} {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		var fields map[string]any
		if err := json.Unmarshal(raw, &fields); err != nil {
			t.Fatal(err)
		}
		for key, value := range fields {
			if value != nil {
				continue
			}
			switch name + "." + key {
			case "identity.attributes", "identity.renewal_paused", "certificate.sans", "discoveryRun.target_results",
				"certificate.not_before", "certificate.not_after":
				// Not part of this change: nil lists, raw JSON and certificate
				// validity bounds that no served path leaves unset.
			default:
				t.Errorf("%s.%s is null: %s", name, key, raw)
			}
		}
	}
	export := emptyListsInPrivacyExport(store.PrivacySubjectExport{})
	raw, _ := json.Marshal(export)
	var fields map[string]any
	_ = json.Unmarshal(raw, &fields)
	for _, key := range []string{"owners", "identities", "certificates", "ssh_keys", "attestations", "tenant_members", "api_tokens", "approvals", "read_models"} {
		if list, ok := fields[key].([]any); !ok || len(list) != 0 {
			t.Errorf("privacy export %s = %v; want []", key, fields[key])
		}
	}
	for _, item := range New(nil, nil, nil).dns01ProviderCatalog() {
		raw, _ := json.Marshal(item)
		if strings.Contains(string(raw), ":null") {
			t.Errorf("DNS-01 catalog item %s answers null: %s", item.Name, raw)
		}
	}
}

func TestOpenAPIDeclaresWhatTheSmokeRunFound(t *testing.T) {
	schemas := New(nil, nil, nil).Spec().Components.Schemas
	hasKind := func(s *Schema, kind string) bool {
		for _, k := range s.Properties["kind"].Enum {
			if k == kind {
				return true
			}
		}
		return false
	}
	if !hasKind(schemas["DiscoverySource"], "weak_key_audit") || !hasKind(schemas["DiscoveryMonitoringSource"], "weak_key_audit") {
		t.Error("discovery source responses may carry kind weak_key_audit, which the document must list")
	}
	if hasKind(schemas["DiscoverySourceRequest"], "weak_key_audit") {
		t.Error("an operator cannot register a weak_key_audit source; the request enum must not list it")
	}
	record := schemas["AssuranceRecord"]
	for _, field := range []string{"owner", "revocation"} {
		p := record.Properties[field]
		null := false
		for _, alt := range p.OneOf {
			null = null || alt.Type == "null"
		}
		if !null {
			t.Errorf("AssuranceRecord.%s comes back null and must be declared nullable", field)
		}
	}
}

// A seam that returns a ready problem as its error answered 500 because the
// shared writer did not know the type: POST /secrets/scans/repositories/{provider}/webhook
// and /secrets/scans/third-party/{provider}/ingest with the secrets surface off.
func TestWriteErrorAnswersAReturnedProblemAsItself(t *testing.T) {
	code, p, body := smokeWriteError(t, fmt.Errorf("ingest: %w", secretsDisabledProblem()))
	if code != http.StatusNotFound || p.Detail != "secrets surface is not enabled" {
		t.Fatalf("returned problem = %d %s; want its own 404", code, body)
	}
}
