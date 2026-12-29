// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/migration"
)

func TestMCPMigrationAssessmentScopeAndEvidence(t *testing.T) {
	const name = "rest_assess_migration"
	view, ok := mcpInventoryViews[name]
	if !ok || view.scoped == nil || view.validateBody == nil {
		t.Fatal("assessment still returns a receipt")
	}
	const first = "18c3277c-6550-4f7e-ab10-000000000001"
	const last = "18c3277c-6550-4f7e-ab10-000000000002"
	encode := func(value any) []byte {
		t.Helper()
		b, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	plan := migration.Plan{ID: "private-plan", MinTrustPercent: 70, Waves: []migration.Wave{
		{ID: "private-wave", Ordinal: 9, Members: []string{last}},
		{ID: "private-wave", Ordinal: -1, Members: []string{first}},
		{Ordinal: 0},
	}}
	request := mcpCallRequest{Body: json.RawMessage(`{"plan_id":"private-plan","min_trust_percent":70,"waves":[{"id":"private-wave","ordinal":9,"members":["` + last + `"]},{"id":"private-wave","ordinal":-1,"members":["` + first + `"]},{}]}`)}
	if _, err := view.query(request); err != nil {
		t.Fatalf("valid threshold plan rejected: %v", err)
	}
	facts := map[string]migration.MemberFacts{
		first: {HasDeploymentTarget: true, HasVerifyAddress: true, TrustStoresObserved: 1, Predecessor: &migration.PredecessorFacts{
			CertificateID: "private-cert", ExternalCAID: "private-vendor", CAName: "private-issuer", Serial: "private-serial",
		}},
		last: {Predecessor: &migration.PredecessorFacts{Problem: "private-problem"}},
	}
	normal := migration.Assess(plan, facts)
	got, err := view.result(name, request, encode(normal))
	if err != nil || len(got.Findings) != 3 || len(got.Citations) != 3 || got.Sufficient == nil || !*got.Sufficient || got.Truncated {
		t.Fatal("expected a complete assessment")
	}
	s, a, b := got.Findings[0].Attributes, got.Findings[1].Attributes, got.Findings[2].Attributes
	if s["members"] != "2" || s["waves"] != "3" || s["blocked"] != "1" || s["migratable"] != "1" || s["unknowns"] != "3" || s["revoke_predecessors"] != "false" ||
		a["identity_id"] != first || a["wave_ordinal"] != "-1" || a["blocked"] != "false" || a["blockers"] != "" ||
		b["identity_id"] != last || b["blockers"] != "no_trust_store_observed,no_deployment_target,no_verification_address" || b["blocked"] != "true" {
		t.Fatal("wave order, counts or member reasons differ")
	}
	switched := migration.AssessSwitch(plan, facts)
	switchReq := request
	switchReq.Body = bytes.Replace(request.Body, []byte(`"min_trust_percent":70`), []byte(`"require_full_trust":true,"revoke_predecessors":true`), 1)
	got, err = view.result(name, switchReq, encode(switched))
	if err != nil || len(got.Findings) != 3 || got.Findings[0].Attributes["unknowns"] != "4" ||
		got.Findings[1].Attributes["predecessor_revocable"] != "true" || got.Findings[2].Attributes["predecessor_revocable"] != "false" ||
		!strings.Contains(got.Findings[2].Attributes["blockers"], migration.UnknownPredecessorNotRevocable) ||
		bytes.Contains(encode(got), []byte("private-")) {
		t.Fatal("switch evidence unbound or private data copied")
	}
	for _, bad := range []mcpCallRequest{
		{Body: bytes.Replace(request.Body, []byte(`"min_trust_percent":`), []byte(`"revoke_predecessor":true,"min_trust_percent":`), 1)},
		{Body: bytes.Replace(request.Body, []byte(`"ordinal":9`), []byte(`"Ordinal":8,"ordinal":9`), 1)},
		{Body: append(bytes.Clone(request.Body), []byte(`{}`)...)},
		{}, {Body: []byte("null")}, {Body: []byte(`{"waves":[],"require_full_trust":true}`)},
		{Body: request.Body, Subject: "extra"}, {Body: request.Body, PathParams: map[string]string{"id": first}},
		{Body: request.Body, Query: map[string]string{"limit": "1"}},
		{Body: bytes.Replace(request.Body, []byte(last), []byte(first), 1)},
		{Body: bytes.Replace(request.Body, []byte(last), []byte("bad-member"), 1)},
		{Body: bytes.Replace(request.Body, []byte(`"ordinal":9`), []byte(`"ordinal":0`), 1)},
		{Body: bytes.Replace(request.Body, []byte(`"min_trust_percent":70`), []byte(`"min_trust_percent":0`), 1)},
		{Body: bytes.Replace(request.Body, []byte(`"members":`), []byte(`"members":[],"members":`), 1)},
	} {
		if _, err := view.query(bad); err == nil || strings.Contains(err.Error(), "private-") {
			t.Fatal("bad selector accepted or user text reflected")
		}
	}
	malformed := func(label string, req mcpCallRequest, body []byte) {
		t.Helper()
		if _, err := view.result(name, req, body); err == nil {
			t.Fatalf("accepted inconsistent %s", label)
		}
	}
	malformed("different operation mode", request, encode(switched))
	malformed("excessive nesting", request, bytes.Replace(encode(normal), []byte(`"unknowns":`), []byte(`"extra":[[[[[[[[[[]]]]]]]]]],"unknowns":`), 1))
	malformed("missing switch records", switchReq, encode(normal))
	for _, edit := range [][2]string{
		{`"plan_id":"private-plan",`, ""}, {`"private-plan"`, `"different"`}, {`"private-wave"`, `"different"`},
		{`"ordinal":-1`, `"ordinal":1`}, {`"ordinal":0,`, ""}, {`"members":null,`, ""}, {`"blocked":null`, `"blocked":["` + first + `"]`},
		{`"members":2,`, ""}, {`"migratable":1,`, ""}, {`"members":2`, `"members":1`}, {`"migratable":1`, `"migratable":2`},
		{`"members":2`, `"members":3,"members":2`}, {`"members":2`, `"members":null`}, {`"migratable":1`, `"migratable":null`},
		{`"revoke_predecessors":false`, `"revoke_predecessors":null`},
		{`"members":["` + last + `"]`, `"members":["` + first + `"]`},
		{`"blocked":["` + last + `"]`, `"blocked":["` + last + `","` + last + `"]`},
		{`"member":"` + last + `"`, `"member":"` + first + `"`},
		{"no_deployment_target", "no_trust_store_observed"}, {"no_deployment_target", "private-unknown"},
		{"no_deployment_target", "predecessor_not_revocable"}, {`"unknowns":`, `"ignored":`},
	} {
		wire := encode(normal)
		if !bytes.Contains(wire, []byte(edit[0])) {
			t.Fatalf("stale test fragment %s", edit[0])
		}
		malformed(edit[0], request, bytes.Replace(wire, []byte(edit[0]), []byte(edit[1]), 1))
	}
	wire := encode(switched)
	malformed("contradictory predecessor", switchReq, bytes.Replace(wire, []byte(`"revocable":false`), []byte(`"revocable":true`), 1))
	malformed("missing revocability", switchReq, bytes.Replace(wire, []byte(`"revocable":false,`), nil, 1))
	switched.Predecessors[1].Member = first
	malformed("duplicate predecessor", switchReq, encode(switched))
}

func TestMCPMigrationAssessmentBoundAndEmpty(t *testing.T) {
	const name = "rest_assess_migration"
	v, ok := mcpInventoryViews[name]
	if !ok || v.scoped == nil {
		t.Fatal("missing migration projection")
	}
	for _, size := range []int{0, 1, mcpEvidenceFindingLimit - 1, mcpEvidenceFindingLimit, migration.MaxCohortPlanMembers} {
		members := make([]string, size)
		for i := range members {
			members[i] = fmt.Sprintf("00000000-0000-0000-0000-%012d", i)
		}
		raw, err := json.Marshal(map[string]any{"require_full_trust": true, "waves": []any{map[string]any{"members": members}}})
		if err != nil {
			t.Fatal(err)
		}
		plan := migration.Plan{RequireFullTrust: true, Waves: []migration.Wave{{Members: members}}}
		assessment := migration.Assess(plan, nil)
		body, err := json.Marshal(assessment)
		if err != nil {
			t.Fatal(err)
		}
		req := mcpCallRequest{Body: raw}
		if _, err := v.query(req); err != nil {
			t.Fatal(err)
		}
		out, err := v.result(name, req, body)
		truncated := size >= mcpEvidenceFindingLimit
		if err != nil || len(out.Findings) != min(1+size, mcpEvidenceFindingLimit) || len(out.Citations) != len(out.Findings) ||
			out.Truncated != truncated || out.Sufficient == nil || *out.Sufficient == truncated ||
			out.Findings[0].Attributes["blocked"] != fmt.Sprint(size) {
			t.Fatalf("wrong limit or totals for %d members", size)
		}
		if truncated {
			assessment.Unknowns[size-1].Kind = "unknown"
			body, err = json.Marshal(assessment)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = v.result(name, req, body); err == nil {
				t.Fatal("ignored invalid row past the output limit")
			}
		}
	}
}
