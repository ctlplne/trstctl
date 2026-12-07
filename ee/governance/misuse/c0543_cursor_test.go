// SPDX-License-Identifier: LicenseRef-trstctl-EE

package misuse_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"trstctl.com/trstctl/ee/governance/misuse"
	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/authz"
)

// sequenceReader serves findings whose event sequences are far apart, the way
// a busy deployment's shared stream spaces one tenant's findings.
type sequenceReader struct{ sequences []int64 }

func (r sequenceReader) ListFindings(_ context.Context, _ string, f misuse.FindingFilter) ([]misuse.Finding, error) {
	var out []misuse.Finding
	for _, seq := range r.sequences {
		if f.Before != 0 && seq >= f.Before {
			continue
		}
		if len(out) == f.Limit {
			break
		}
		out = append(out, misuse.Finding{ID: "f" + strconv.FormatInt(seq, 10), Rule: misuse.RuleSecretReadBurst, CredentialID: "tok", Sequence: seq})
	}
	return out, nil
}

// C0543: the findings cursor was the event sequence. It is sealed per tenant
// and endpoint: the next page still starts below the same finding, the cursor
// shows no sequence or distance, and another tenant's cursor is refused.
func TestC0543FindingsCursorIsSealedPerTenant(t *testing.T) {
	const tenantA, tenantB = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"
	reader := sequenceReader{sequences: []int64{9_000_041, 5_000_017, 41}}
	role := authz.Role{Name: "auditor", Permissions: []authz.Permission{authz.AuditRead}}
	get := func(tenant, query string) (int, misuse.FindingList) {
		principal := authz.Principal{TenantID: tenant, Subject: "operator", Grants: []authz.Grant{{Role: role, Scope: authz.Scope{TenantID: tenant}}}}
		a := api.New(nil, nil, nil, api.WithLicensedRoutes(misuse.Routes(reader)...), api.WithRoles(role),
			api.WithPrincipalResolver(func(*http.Request) (authz.Principal, error) { return principal, nil }))
		rec := httptest.NewRecorder()
		a.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/misuse/findings"+query, nil))
		var list misuse.FindingList
		if rec.Code == http.StatusOK {
			if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
				t.Fatal(err)
			}
		}
		return rec.Code, list
	}
	code, first := get(tenantA, "?limit=1")
	if code != http.StatusOK || len(first.Items) != 1 || first.NextCursor == "" {
		t.Fatalf("first page = %d %+v", code, first)
	}
	if first.NextCursor == "9000041" {
		t.Fatal("the cursor is the raw event sequence")
	}
	code, second := get(tenantA, "?limit=1&cursor="+first.NextCursor)
	if code != http.StatusOK || len(second.Items) != 1 || second.Items[0].ID != "f5000017" || second.NextCursor == "" {
		t.Fatalf("second page = %d %+v", code, second)
	}
	// The cursors show neither the sequences nor their distance, and a second
	// tenant is shown a different cursor for the same position.
	if len(first.NextCursor) != len(second.NextCursor) {
		t.Fatal("cursor length leaks the size of the position")
	}
	if _, other := get(tenantB, "?limit=1"); other.NextCursor == first.NextCursor {
		t.Fatal("two tenants see the same cursor")
	}
	// Refused: another tenant's cursor, the old raw form, and a guess.
	for name, cursor := range map[string]string{"raw sequence": "9000041", "guess": "abc"} {
		if code, _ := get(tenantA, "?cursor="+cursor); code != http.StatusBadRequest {
			t.Fatalf("%s cursor answered %d, want 400", name, code)
		}
	}
	if code, _ := get(tenantB, "?cursor="+first.NextCursor); code != http.StatusBadRequest {
		t.Fatalf("another tenant's cursor answered %d, want 400", code)
	}
}
