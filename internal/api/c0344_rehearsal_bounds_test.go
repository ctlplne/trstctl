// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/rehearsal"
)

func c0344Request(ids []string) rehearsalScenarioRequest {
	return rehearsalScenarioRequest{Name: "drill", Kind: string(rehearsal.Kinds()[0]),
		Candidate: rehearsal.Candidate{Kind: "identity", Ref: "x"},
		DataSet:   rehearsal.DataSet{Kind: "identities", IdentityIDs: ids}}
}

// TestC0344RehearsalScenarioIsBounded proves a scenario cannot name an
// unbounded data set or free text.
func TestC0344RehearsalScenarioIsBounded(t *testing.T) {
	const id = "11111111-1111-4111-8111-111111111111"
	many := make([]string, rehearsalDataSetLimit+1)
	for i := range many {
		many[i] = id
	}
	req := c0344Request(many)
	if req.validate() == nil {
		t.Fatal("more identities than the cap were accepted")
	}
	req = c0344Request([]string{id, id, id})
	if err := req.validate(); err != nil || len(req.DataSet.IdentityIDs) != 1 {
		t.Fatalf("duplicates must collapse: %v %v", err, req.DataSet.IdentityIDs)
	}
	req = c0344Request([]string{"not-a-uuid"})
	if req.validate() == nil {
		t.Fatal("a non-UUID identity id was accepted")
	}
	req = c0344Request(nil)
	req.Candidate.Ref = strings.Repeat("x", rehearsalTextLimit+1)
	if req.validate() == nil {
		t.Fatal("an oversized candidate ref was accepted")
	}
}

// TestC0344SandboxRunNeedsConnectorsWrite proves the sandbox mode is held to
// the direct connector test route's permission.
func TestC0344SandboxRunNeedsConnectorsWrite(t *testing.T) {
	const tenant = "11111111-1111-4111-8111-111111111111"
	as := func(perms ...authz.Permission) context.Context {
		return context.WithValue(context.Background(), principalCtxKey, authz.Principal{TenantID: tenant, Subject: "s",
			Grants: []authz.Grant{{Role: authz.Role{Name: "r", Permissions: perms}, Scope: authz.Scope{TenantID: tenant}}}})
	}
	a := New(nil, nil, nil)
	r := httptest.NewRequest(http.MethodPost, "/api/v1/rehearsals/x/runs", nil)
	err := a.requireSandboxConnectorAuthority(as(authz.IncidentsGameDay), r, tenant)
	if ae, ok := err.(*apiError); !ok || ae.status != http.StatusForbidden {
		t.Fatalf("err = %v, want 403", err)
	}
	if err := a.requireSandboxConnectorAuthority(as(authz.IncidentsGameDay, authz.ConnectorsWrite), r, tenant); err != nil {
		t.Fatalf("a connectors:write holder was refused: %v", err)
	}
}

// TestC0344RehearsalSchemaDeclaresDataSetBounds proves the published schema
// carries the data-set caps and a run has a deadline.
func TestC0344RehearsalSchemaDeclaresDataSetBounds(t *testing.T) {
	var data *Schema
	for _, s := range rehearsalSchemas() {
		if d := s.Properties["data_set"]; d != nil && d.Properties["identity_ids"] != nil {
			data = d
		}
	}
	if data == nil || data.Properties["identity_ids"].MaxItems != rehearsalDataSetLimit || data.Properties["secret_refs"].MaxItems != rehearsalDataSetLimit {
		t.Fatal("data set schema lacks maxItems")
	}
	if rehearsalRunTimeout <= 0 {
		t.Fatal("a run needs a deadline")
	}
}
