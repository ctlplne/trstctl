// SPDX-License-Identifier: BUSL-1.1

package adcsforests

import (
	"encoding/json"
	"io/fs"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/crypto/jose"
	"trstctl.com/trstctl/internal/store"
)

// An older request can finish after a newer one. An empty pending list
// does not say which issued rows were in the last complete forest read.
func TestRetirementComparesEveryObservedRequest(t *testing.T) {
	w := newWorld(t)
	f := w.forest("alpha", "a.example", configA)
	w.clock = w.clock.Add(time.Minute)
	row := func(id int, serial string) relay.ADCSForestCertificate {
		return relay.ADCSForestCertificate{CAConfig: configA, RequestID: id, Serial: serial, NotAfter: w.clock.Add(time.Hour)}
	}
	seven, nine, eleven := row(7, "77"), row(9, "99"), row(11, "aa")
	read := func(certs ...relay.ADCSForestCertificate) {
		t.Helper()
		w.read(f.ID, relay.ADCSForestReport{Done: true, Certificates: certs})
	}
	read(nine)
	group := Group{ForestID: f.ID, CAConfig: configA, IssuerID: "new-ca"}
	pid, _ := w.onePlan(group)
	operator := as(w.ctx, "operator")
	req := RetireRequest{ForestID: f.ID, Authority: configA}
	if err := w.s.Accept(as(w.ctx, "anna"), w.moves, w.tenant, pid, "anna", "accept-nine", ExceptionRequest{ForestID: f.ID, Authority: configA, Serial: nine.Serial, Reason: "host isolated until shutdown"}); err != nil {
		t.Fatal(err)
	}
	w.publication(f, "ca.a.example", `{"name":"Corp Issuing CA","dns_name":"ca.a.example","templates":[]}`, w.clock)
	w.databaseRead(f, w.clock, 1, true, false, 0, store.ADCSPendingRequest{RequestID: 7})
	refusedWith(t, w.s.Retire(operator, w.moves, w.tenant, pid, req), "cannot be retired yet")
	w.databaseRead(f, w.clock, 2, true, false, 0)
	if err := w.s.Retire(operator, w.moves, w.tenant, pid, req); err != nil {
		t.Fatal(err)
	}

	// An old decision recorded only the maximum. Never guess its membership
	// from today's scan, even if replay happens to see other data nearby.
	legacy, _ := w.onePlan(group)
	if err := record(operator, w.st, w.log, w.tenant, "old-decision", EventAuthorityRetired, AuthorityRetired{
		ProgramID: legacy, ForestID: f.ID, CAConfig: configA, LastRequestID: 9, Criteria: []Criterion{{Name: "forest_known", Met: true, Detail: "The forest was read."}},
	}, nil); err != nil {
		t.Fatal(err)
	}

	check := func(program, label string, want int) {
		t.Helper()
		got, err := w.s.Retirement(w.ctx, w.moves, w.tenant, program)
		if err != nil || len(got.Authorities) != 1 || got.Authorities[0].RetiredAt == nil {
			t.Fatalf("%s retirement: %+v %v", label, got, err)
		}
		if n := got.Authorities[0].IssuedSince; n != want {
			t.Errorf("%s: got %d newly observed requests, want %d", label, n, want)
		}
	}
	check(pid, "unchanged", 0)
	w.read(f.ID, relay.ADCSForestReport{Done: true, Certificates: []relay.ADCSForestCertificate{seven}, Rejected: 1})
	check(pid, "rejected read", 0)
	read(seven, nine)
	check(pid, "request 7 appeared below 9", 1)
	read(seven, nine, eleven)
	check(pid, "late 7 and ordinary 11", 2)
	check(legacy, "old maximum only", 1)
	if err := w.s.Retire(operator, w.moves, w.tenant, pid, req); err != nil {
		t.Fatal(err)
	}
	w.replayForests()
	check(pid, "after retry and replay", 2)
	check(legacy, "no backfill on replay", 1)

	for _, program := range []string{pid, legacy} {
		evidence, err := w.s.Evidence(w.ctx, w.moves, w.tenant, program, "auditor")
		if err != nil {
			t.Fatal(err)
		}
		jwks, err := w.signer.PublicJWKS()
		if err != nil {
			t.Fatal(err)
		}
		keys, err := jose.ParseJWKSet(jwks)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := keys.VerifyArtifact(evidence.Signed, jose.ArtifactADCSForestsEvidence)
		if err != nil {
			t.Fatal(err)
		}
		var m evidenceManifest
		if err := json.Unmarshal(raw, &m); err != nil || len(m.Forests) != 1 || len(m.Forests[0].Authorities) != 1 {
			t.Fatalf("invalid evidence: %+v %v", m, err)
		}
		if limited := slices.ContainsFunc(m.NotCovered, func(s string) bool { return strings.Contains(s, "maximum request ID") }); limited != (program == legacy) {
			t.Errorf("wrong coverage for legacy=%v: %v", program == legacy, m.NotCovered)
		}
		want := 2
		if program == legacy {
			want = 1
		}
		if got := m.Forests[0].Authorities[0].IssuedSince; got != want {
			t.Errorf("signed count %d, want %d", got, want)
		}
	}
	read(nine, eleven)
	check(pid, "7 no longer in latest read", 1)
	read(seven, nine, eleven)
	check(pid, "repeated observations do not accumulate", 2)
}

// A verified empty inventory differs from no inventory. The same request
// number can already exist at another CA or in another forest.
func TestRetirementComparesEmptyReadWithinOneAuthority(t *testing.T) {
	w := newWorld(t)
	const otherCA = `ca2.a.example\Other CA`
	a := w.forest("alpha", "a.example", configA, otherCA)
	b := w.forest("beta", "b.example", configA)
	w.clock = w.clock.Add(time.Minute)
	expires := w.clock.Add(time.Hour)
	w.read(b.ID, report(configA, "bb", expires))
	last := report(otherCA, "cc", expires)
	last.CAIndex = 1
	w.read(a.ID, relay.ADCSForestReport{CAIndex: 1})
	w.answerLast(last)
	pid, _ := w.onePlan(Group{ForestID: a.ID, CAConfig: configA, IssuerID: "new-ca"})
	w.publication(a, "ca.a.example", `{"name":"Corp Issuing CA","dns_name":"ca.a.example","templates":[]}`, w.clock)
	w.databaseRead(a, w.clock, 1, true, false, 0)
	if err := w.s.Retire(as(w.ctx, "operator"), w.moves, w.tenant, pid, RetireRequest{ForestID: a.ID, Authority: configA}); err != nil {
		t.Fatal(err)
	}
	_, foreign, err := w.s.decisions(w.ctx, uuid.NewString(), pid)
	if err != nil || len(foreign) != 0 {
		t.Fatalf("other tenant could see the baseline: %+v %v", foreign, err)
	}
	check := func(want int) {
		t.Helper()
		got, err := w.s.Retirement(w.ctx, w.moves, w.tenant, pid)
		if err != nil || len(got.Authorities) != 1 || got.Authorities[0].RetiredAt == nil ||
			got.Authorities[0].maximumOnly || got.Authorities[0].IssuedSince != want {
			t.Fatalf("empty baseline: %+v %v, want count %d with full coverage", got, err, want)
		}
	}
	check(0)
	first := report(configA, "aa", expires)
	first.Done, first.CAIndex = false, 1
	w.read(a.ID, first)
	check(0) // wait for every page
	w.answerLast(last)
	check(1)
	w.replayForests()
	check(1)
}

// Exercise the real prior schema and an existing decision. A later inventory
// cannot establish which IDs were visible when that decision was recorded.
func TestRetirementBaselineUpgradePreservesOldDecision(t *testing.T) {
	old := func() *store.Store {
		t.Helper()
		prior := fstest.MapFS{}
		files, err := fs.Glob(MigrationsFS(), "migrations/95000[1-4]_*.sql")
		if err != nil || len(files) != 4 {
			t.Fatalf("prior migrations: %v %v", files, err)
		}
		for _, name := range files {
			raw, err := fs.ReadFile(MigrationsFS(), name)
			if err != nil {
				t.Fatal(err)
			}
			prior[name] = &fstest.MapFile{Data: raw}
		}
		all := databases.ExtraMigrations
		defer func() { databases.ExtraMigrations = all }()
		databases.ExtraMigrations = []fs.FS{prior}
		return databases.Open(t)
	}()
	w := &world{t: t, ctx: t.Context(), st: old, tenant: uuid.NewString()}
	pid, fid := uuid.NewString(), uuid.NewString()
	w.exec(`INSERT INTO adcs_retirements (tenant_id,program_id,forest_id,ca_config,retired_at,retired_by,last_request_id,criteria)
			VALUES ($1,$2,$3,$4,now(),'reviewer',9,'[{"name":"forest_known","met":true,"detail":"Previously checked"}]')`, w.tenant, pid, fid, configA)
	old.WithExtraMigrations(MigrationsFS())
	if err := old.Migrate(w.ctx); err != nil {
		t.Fatal(err)
	}
	_, records, err := (&Service{Store: old}).decisions(w.ctx, w.tenant, pid)
	r := records[fid+"\x00"+configA]
	if err != nil || r.baseline != nil || r.lastRequestID != 9 || r.by != "reviewer" || len(r.criteria) != 1 || r.criteria[0].Detail != "Previously checked" {
		t.Fatalf("migration changed the decision or manufactured a baseline: %+v %v", r, err)
	}
}
