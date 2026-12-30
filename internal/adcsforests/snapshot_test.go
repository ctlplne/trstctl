// SPDX-License-Identifier: BUSL-1.1

package adcsforests

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/eventspec"
	"trstctl.com/trstctl/internal/privacy"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

func TestSiteNeedsOneMatchingCertificateAndAuthority(t *testing.T) {
	w := newWorld(t)
	a := w.forest("alpha", "a.example", configA)
	b := w.forest("beta", "b.example", configB)
	expires := w.clock.Add(readFresh)
	w.read(a.ID, report(configA, "1a", expires))
	w.read(b.ID, report(configB, "1a", expires))
	w.certificate("001A", issuerA, "aaaa")
	w.moves.sites[issuerA] = []api.MoveSite{{Key: "identity:alpha", Kind: "managed", Place: "host-a", Fingerprint: "aaaa"}}
	w.moves.sites[issuerB] = []api.MoveSite{{Key: "identity:beta", Kind: "managed", Place: "host-b", Fingerprint: "bbbb"}}
	check := func(f Forest) {
		t.Helper()
		page, err := w.s.Certificates(w.ctx, w.moves, w.tenant, f.ID, 100, "")
		if err != nil || len(page.Items) != 1 || page.Items[0].Inventoried || len(page.Items[0].Places) != 0 {
			t.Errorf("ambiguous %s inherited a certificate or site: %+v %v", f.Name, page, err)
		}
	}
	// Two ledgers match one inventory row. Neither gets to claim it.
	check(a)
	check(b)
	w.certificate("1a", issuerB, "bbbb")
	check(a)
	check(b)
	pid, _ := w.onePlan(Group{ForestID: a.ID, CAConfig: configA, IssuerID: "new-ca"})
	program, err := w.s.Program(w.ctx, w.moves, w.tenant, pid)
	if err != nil || len(program.Groups) != 1 || len(program.Groups[0].Pending) != 0 || program.Groups[0].Unplaced != 1 {
		t.Fatalf("ambiguous site entered the migration plan: %+v %v", program, err)
	}
	// A single ledger may also match more than one inventory row.
	w.read(b.ID, relay.ADCSForestReport{Done: true})
	check(a)
}

// As in the database projection, the relay summary and its list share a
// sequence. The next database event can replace just the summary.
func (w *world) databaseRead(f Forest, at time.Time, seq uint64, listed, truncated bool, rejected int, pending ...store.ADCSPendingRequest) {
	w.t.Helper()
	sum := store.ADCSDatabaseSummary{TenantID: w.tenant, CAConfig: f.CAConfigs[0], Source: "relay:" + f.RelayID, IngestedAt: at, Pending: len(pending), RowsRejected: rejected, Total: len(pending), RowsRead: len(pending) + rejected}
	if err := w.st.WithTenant(w.ctx, w.tenant, func(tx pgx.Tx) error {
		if err := w.st.ApplyADCSDatabaseIngestedTx(w.ctx, tx, sum, seq); err != nil || !listed {
			return err
		}
		return w.st.ReplaceADCSPendingRequestsTx(w.ctx, tx, w.tenant, sum.CAConfig, pending, truncated, at, seq)
	}); err != nil {
		w.t.Fatal(err)
	}
}

func TestRetirementRequiresUniqueAndCurrentPendingEvidence(t *testing.T) {
	const short = `ca01\Corp Issuing CA`
	w := newWorld(t)
	a := w.forest("alpha", "a.example", short)
	w.read(a.ID, relay.ADCSForestReport{Done: true})
	pid, _ := w.onePlan(Group{ForestID: a.ID, CAConfig: short, IssuerID: "new-ca"})
	w.clock = w.clock.Add(time.Minute)
	w.publication(a, "ca01.a.example", `{"name":"Corp Issuing CA","dns_name":"ca01.a.example","templates":[]}`, w.clock)
	check := func(label string, want bool) {
		t.Helper()
		got, err := w.s.Retirement(w.ctx, w.moves, w.tenant, pid)
		if err != nil || len(got.Authorities) != 1 {
			t.Fatalf("%s: %+v %v", label, got, err)
		}
		for _, c := range got.Authorities[0].Criteria {
			if c.Name == "no_pending_requests" {
				if c.Met != want || got.Authorities[0].Ready != want || (!want && c.Step == "") {
					t.Errorf("%s: ready=%v, pending criterion %+v, want %v", label, got.Authorities[0].Ready, c, want)
				}
				return
			}
		}
		t.Fatal("missing pending criterion")
	}
	w.databaseRead(a, w.clock, 1, true, false, 0)
	check("unique", true)
	w.databaseRead(a, w.clock, 2, true, true, 0)
	check("truncated", false)
	w.databaseRead(a, w.clock.Add(-readFresh-time.Minute), 3, true, false, 0)
	check("old", false)
	w.databaseRead(a, a.CreatedAt.Add(-time.Minute), 4, true, false, 0)
	check("before registration", false)
	w.databaseRead(a, w.clock, 5, true, false, 1)
	check("rejected row", false)
	w.databaseRead(a, w.clock, 6, true, false, 0)
	w.databaseRead(a, w.clock, 7, false, false, 0)
	check("summary superseded listing", false)
	w.databaseRead(a, w.clock, 8, true, false, 0, store.ADCSPendingRequest{RequestID: 42})
	check("pending in alpha", false)
	b := w.forest("beta", "b.example", short)
	w.databaseRead(b, w.clock, 9, true, false, 0)
	check("empty in beta", false)
	if err := w.s.Retire(as(w.ctx, "operator"), w.moves, w.tenant, pid, RetireRequest{ForestID: a.ID, Authority: short}); err == nil {
		t.Error("an empty result from another forest authorized retirement")
	}
	w.databaseRead(a, w.clock, 10, true, false, 0)
	check("alpha read again", true)
	source := uuid.NewString()
	w.exec(`INSERT INTO discovery_sources (id,tenant_id,kind,name,config,created_at,updated_at)
        SELECT $3,tenant_id,kind,'source-gamma',config,now(),now() FROM discovery_sources WHERE tenant_id=$1 AND id=$2`, w.tenant, a.SourceID, source)
	if _, err := w.s.AddForest(as(w.ctx, "operator"), w.tenant, uuid.NewString(), ForestRequest{Name: "gamma", DNSName: "g.example", SourceID: source, CAConfigs: []string{short}}); err != nil {
		t.Fatal(err)
	}
	check("ambiguous even with relay", false)
}

func (w *world) answerLast(r relay.ADCSForestReport) {
	w.t.Helper()
	var job relay.ADCSForestReadIntent
	if err := json.Unmarshal(w.q.entries[len(w.q.entries)-1].Payload, &job); err != nil {
		w.t.Fatal(err)
	}
	r.ReadID, r.Page = job.ReadID, job.Page
	if err := w.s.RecordPage(w.ctx, w.tenant, job, r); err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) snapshot(f Forest, serial, partner string, known bool, rejected int) Forest {
	w.t.Helper()
	current, err := w.s.Forest(w.ctx, w.tenant, f.ID)
	if err != nil {
		w.t.Fatal(err)
	}
	if current.ReadID == "" {
		w.expectStaged(w.tenant, f.ID, 0)
	}
	view, err := w.s.view(w.ctx, w.tenant, current, true, true)
	if err != nil {
		w.t.Fatal(err)
	}
	rows, err := w.s.ledger(w.ctx, w.tenant, f.ID, "")
	if err != nil || len(rows) != 1 || rows[0].Serial != serial || len(view.Trusts) != 1 || view.Trusts[0].Partner != partner ||
		view.Reach.Known != known || (!known && view.Reach.Why == "") || view.Rejected != rejected || current.OKAt == nil ||
		(f.OKAt != nil && !known && !f.OKAt.Equal(*current.OKAt)) {
		w.t.Errorf("want serial=%s trust=%s known=%v rejected=%d as_of=%v, got rows=%+v view=%+v err=%v", serial, partner, known, rejected, f.OKAt, rows, view, err)
	}
	return current
}

func snapshotReport(w *world, serial, partner string) relay.ADCSForestReport {
	r := report(configA, serial, w.clock.Add(3*readFresh))
	r.Trusts = []relay.ADCSForestTrust{{Partner: partner, Direction: "both ways", Kind: "forest"}}
	return r
}

func TestRejectedReadsPreserveLastCompleteEvidence(t *testing.T) {
	w := newWorld(t)
	a := w.forest("alpha", "a.example", configA)
	w.read(a.ID, snapshotReport(w, "1a", "original.example"))
	a = w.snapshot(a, "1a", "original.example", true, 0)
	w.read(a.ID, relay.ADCSForestReport{Done: true, TrustsRead: true, Rejected: 1})
	w.snapshot(a, "1a", "original.example", false, 1)
	first := snapshotReport(w, "2b", "partial.example")
	first.Done, first.AfterID, first.Rejected = false, 7, 2
	w.read(a.ID, first)
	w.replayForests()
	w.answerLast(relay.ADCSForestReport{Done: true})
	w.snapshot(a, "1a", "original.example", false, 2)
	w.replayForests()
	w.snapshot(a, "1a", "original.example", false, 2)
	first.Rejected = 0
	w.read(a.ID, first)
	w.answerLast(relay.ADCSForestReport{Done: true, Certificates: first.Certificates})
	w.snapshot(a, "1a", "original.example", false, 1)
	w.read(a.ID, snapshotReport(w, "3c", "recovered.example"))
	w.snapshot(a, "3c", "recovered.example", true, 0)
}

func TestInterruptedReadsKeepCertificatesAndTrustsTogether(t *testing.T) {
	w := scheduledWorld(t)
	f := w.forest("alpha", "a.example", configA)
	w.read(f.ID, snapshotReport(w, "1a", "original.example"))
	f = w.snapshot(f, "1a", "original.example", true, 0)
	w.schedule(f, true)
	w.clock = w.clock.Add(readEvery + time.Minute)
	w.exec(`UPDATE agents SET last_seen_at=$3 WHERE tenant_id=$1 AND id=$2`, w.tenant, f.RelayID, w.clock)
	w.expectReads(2)
	first := snapshotReport(w, "2b", "partial.example")
	first.Done, first.AfterID = false, 7
	w.answerLast(first)
	w.snapshot(f, "1a", "original.example", false, 0)
	w.expectStaged(w.tenant, f.ID, 1)
	w.schedule(f, false)
	w.snapshot(f, "1a", "original.example", false, 0)
	w.replayForests()
	w.snapshot(f, "1a", "original.example", false, 0)
	w.read(f.ID, first)
	w.answerLast(relay.ADCSForestReport{Error: "offline"})
	w.snapshot(f, "1a", "original.example", false, 0)
	w.read(f.ID, first)
	w.replayForests()
	w.answerLast(relay.ADCSForestReport{Done: true})
	w.snapshot(f, "2b", "partial.example", true, 0)
	w.replayForests()
	w.snapshot(f, "2b", "partial.example", true, 0)
}

func TestScheduleAndPageNeedLiveAssignedSource(t *testing.T) {
	w := scheduledWorld(t)
	a := w.forest("alpha", "a.example", configA)
	w.schedule(a, true)
	w.expectReads(1)
	w.exec(`UPDATE discovery_sources SET config=jsonb_set(config,'{relay_agent_id}',to_jsonb($3::text)) WHERE tenant_id=$1 AND id=$2`, w.tenant, a.SourceID, uuid.NewString())
	w.answerLast(relay.ADCSForestReport{AfterID: 7})
	if len(w.q.entries) != 1 {
		t.Error("page queued after relay reassignment")
	}
	w.schedule(a, false)
	if _, err := w.s.SetSchedule(as(w.ctx, "operator"), w.tenant, a.ID, uuid.NewString(), true); err == nil {
		t.Error("scheduler accepted a source naming another relay")
	}
	w.exec(`UPDATE discovery_sources SET deleted_at=now() WHERE tenant_id=$1 AND id=$2`, w.tenant, a.SourceID)
	if _, err := w.s.SetSchedule(as(w.ctx, "operator"), w.tenant, a.ID, uuid.NewString(), true); err == nil {
		t.Error("scheduler accepted a removed source")
	}
}

func (w *world) expectStaged(tenantID, forestID string, want int) {
	w.t.Helper()
	var count int
	err := w.st.WithTenant(w.ctx, tenantID, func(tx pgx.Tx) error {
		// Select the owner explicitly even when running as a different
		// tenant. An application filter cannot hide a missing RLS policy.
		return tx.QueryRow(w.ctx, `SELECT count(*) FROM adcs_forest_read_pages
            WHERE tenant_id=$1 AND forest_id=$2`, w.tenant, forestID).Scan(&count)
	})
	if err != nil || count != want {
		w.t.Fatalf("staged rows %d, want %d: %v", count, want, err)
	}
}

func TestPartialPagesRespectTenantRemovalAndSupersession(t *testing.T) {
	w := newWorld(t)
	f := w.forest("alpha", "a.example", configA)
	first := snapshotReport(w, "1a", "original.example")
	first.Done, first.AfterID = false, 7
	w.read(f.ID, first)
	w.expectStaged(w.tenant, f.ID, 1)
	other := uuid.NewString()
	w.expectStaged(other, f.ID, 0)
	w.schedule(f, false)
	w.expectStaged(w.tenant, f.ID, 1)
	w.clock = w.clock.Add(readPatience + time.Minute)
	if _, err := w.s.Read(as(w.ctx, "operator"), w.tenant, f.ID, uuid.NewString()); err != nil {
		t.Fatal(err)
	}
	w.expectStaged(w.tenant, f.ID, 0)
	w.answerLast(first)
	w.expectStaged(w.tenant, f.ID, 1)
	if _, err := w.s.RemoveForest(w.ctx, w.tenant, f.ID); err != nil {
		t.Fatal(err)
	}
	w.expectStaged(w.tenant, f.ID, 0)
	g := w.forest("beta", "b.example", configB)
	first.Certificates[0].CAConfig = configB
	w.read(g.ID, first)
	w.replayForests()
	w.expectStaged(w.tenant, g.ID, 1)
	projection := NewProjection(w.st)
	for _, tenant := range []string{other, w.tenant} {
		if err := projection.Apply(w.ctx, eventspec.Event{TenantID: tenant, Type: projections.EventTenantOffboarded}); err != nil {
			t.Fatal(err)
		}
		want := 0
		if tenant == other {
			want = 1
		}
		w.expectStaged(w.tenant, g.ID, want)
	}
}

func TestErasureReachesStagedCertificatesBeforePublication(t *testing.T) {
	w := scheduledWorld(t)
	f := w.forest("alpha", "a.example", configA)
	first := snapshotReport(w, "1a", "a.example")
	first.Done, first.AfterID = false, 7
	first.Certificates[0].Requester = "alice"
	first.Certificates[0].CommonName = "alice"
	w.read(f.ID, first)
	erasure, err := w.st.SelectPrivacySubjectErasure(w.ctx, w.tenant, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if err := w.st.WithTenant(w.ctx, w.tenant, func(tx pgx.Tx) error {
		return w.st.ApplyPrivacySubjectErasedTx(w.ctx, tx, erasure)
	}); err != nil {
		t.Fatal(err)
	}
	w.answerLast(relay.ADCSForestReport{Done: true})
	want := privacy.Placeholder(privacy.SubjectRef(w.tenant, "alice"))
	rows, err := w.s.ledger(w.ctx, w.tenant, f.ID, configA)
	if err != nil || len(rows) != 1 || rows[0].Requester != want || rows[0].CommonName != want {
		t.Fatalf("partial inventory brought back the erased identity: %+v %v", rows, err)
	}
}

func TestReadMustCoverEachConfiguredAuthority(t *testing.T) {
	w := newWorld(t)
	f := w.forest("alpha", "a.example", configA, configB)
	if _, err := w.s.Read(as(w.ctx, "operator"), w.tenant, f.ID, uuid.NewString()); err != nil {
		t.Fatal(err)
	}
	var job relay.ADCSForestReadIntent
	if err := json.Unmarshal(w.q.entries[0].Payload, &job); err != nil {
		t.Fatal(err)
	}
	first := report(configA, "1a", w.clock.Add(readFresh))
	first.ReadID = job.ReadID
	if err := w.s.RecordPage(w.ctx, w.tenant, job, first); err == nil {
		t.Fatal("a final page omitted an entire authority")
	}
	first.Done, first.CAIndex = false, 1
	second := report(configB, "2b", w.clock.Add(readFresh))
	second.CAIndex = 1
	second.ReadID = job.ReadID
	wrong := first
	wrong.Certificates = second.Certificates
	if err := w.s.RecordPage(w.ctx, w.tenant, job, wrong); err == nil {
		t.Fatal("the first page accepted a different authority's certificate")
	}
	w.answerLast(first)
	w.replayForests()
	w.answerLast(second)
	rows, err := w.s.ledger(w.ctx, w.tenant, f.ID, "")
	if err != nil || len(rows) != 2 || rows[0].CAConfig != configA || rows[1].CAConfig != configB {
		t.Fatalf("incomplete inventory: %+v %v", rows, err)
	}
}

func (w *world) publication(f Forest, host, raw string, observed time.Time) {
	w.t.Helper()
	w.exec(`INSERT INTO discovery_runs (tenant_id,id,source_id,status,execution,required_agent_id,executed_by_agent_id,created_at,started_at,completed_at)
		VALUES ($1,$2,$3,'succeeded','relay',$4,$4,$5,$5,$5)`, w.tenant, uuid.NewString(), f.SourceID, f.RelayID, observed)
	w.exec(`INSERT INTO adcs_enrollment_service_posture (tenant_id,source_id,domain,service,dns_name,agent_restriction_state,agent_restriction_source,observed_service,observed_by,observed_at)
        VALUES ($1,$2,'unattributed','Corp Issuing CA',$3,'unobserved','test',$4,$5,$6)`, w.tenant, f.SourceID, host, raw, "relay-"+f.Name, observed)
}

func TestRetirementRequiresCurrentPublicationAtConfiguredCA(t *testing.T) {
	w := newWorld(t)
	f := w.forest("alpha", "a.example", configA)
	w.clock = w.clock.Add(time.Minute)
	w.read(f.ID, relay.ADCSForestReport{Done: true})
	pid, _ := w.onePlan(Group{ForestID: f.ID, CAConfig: configA, IssuerID: "new-ca"})
	w.databaseRead(f, w.clock, 1, true, false, 0)
	const empty = `{"name":"Corp Issuing CA","dns_name":"ca.a.example","templates":[]}`
	const host = "ca.a.example"
	w.publication(f, host, empty, w.clock)
	preview, err := w.s.Retirement(w.ctx, w.moves, w.tenant, pid)
	if err != nil || len(preview.Authorities) != 1 || !preview.Authorities[0].Ready {
		t.Fatalf("eligible preview: %+v %v", preview, err)
	}
	// After preview, another scan discovers a published template. The guard
	// used in the event transaction must check the replacement snapshot.
	w.exec(`UPDATE adcs_enrollment_service_posture SET observed_service=jsonb_set(observed_service,'{templates}','["WebServer"]')
		WHERE tenant_id=$1 AND source_id=$2`, w.tenant, f.SourceID)
	check := w.s.checkRetirement(w.ctx, w.tenant, preview.Authorities[0])
	err = w.st.WithTenant(w.ctx, w.tenant, func(tx pgx.Tx) error { return check(w.ctx, tx) })
	refusedWith(t, err, "published template list changed")
	deps, err := w.s.Dependencies(w.ctx, w.moves, w.tenant, f.ID, false)
	if err != nil || len(deps.Authorities) != 1 || len(deps.Authorities[0].Templates) != 1 || deps.Authorities[0].Templates[0].Name != "WebServer" {
		t.Fatalf("published template missing: %+v %v", deps, err)
	}
	for _, tc := range []struct {
		name, host, raw string
		at              time.Time
		alter           string
	}{
		{"old observation without a host or list", "", `{"name":"Corp Issuing CA"}`, w.clock, ""},
		{"missing", host, `{"name":"Corp Issuing CA","dns_name":"ca.a.example"}`, w.clock, ""},
		{"null", host, `{"name":"Corp Issuing CA","dns_name":"ca.a.example","templates":null}`, w.clock, ""},
		{"wrong CA", host, `{"name":"Other CA","dns_name":"ca.a.example","templates":[]}`, w.clock, ""},
		{"other host", "ca.b.example", `{"name":"Corp Issuing CA","dns_name":"ca.b.example","templates":[]}`, w.clock, ""},
		{"inconsistent host", host, `{"name":"Corp Issuing CA","dns_name":"ca.b.example","templates":[]}`, w.clock, ""},
		{"prior registration", host, empty, f.CreatedAt.Add(-time.Minute), ""},
		{"stale", host, empty, w.clock.Add(-readFresh - time.Minute), ""},
		{"future", host, empty, w.clock.Add(time.Minute), ""},
		{"failed refresh", host, empty, w.clock, `INSERT INTO discovery_runs (id,tenant_id,source_id,status,created_at)
			SELECT gen_random_uuid(),tenant_id,source_id,'failed',created_at+interval '1 second' FROM discovery_runs WHERE tenant_id=$1 AND source_id=$2`},
		{"another relay", host, empty, w.clock, `UPDATE adcs_enrollment_service_posture SET observed_by='relay-different' WHERE tenant_id=$1 AND source_id=$2`},
		{"ambiguous", host, empty, w.clock, `INSERT INTO adcs_enrollment_service_posture (tenant_id,source_id,domain,service,dns_name,agent_restriction_state,agent_restriction_source,observed_service,observed_by,observed_at)
			SELECT tenant_id,source_id,domain,upper(service),dns_name,agent_restriction_state,agent_restriction_source,observed_service,observed_by,observed_at FROM adcs_enrollment_service_posture WHERE tenant_id=$1 AND source_id=$2`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w.exec(`DELETE FROM adcs_enrollment_service_posture WHERE tenant_id=$1 AND source_id=$2`, w.tenant, f.SourceID)
			w.exec(`DELETE FROM discovery_runs WHERE tenant_id=$1 AND source_id=$2`, w.tenant, f.SourceID)
			w.publication(f, tc.host, tc.raw, tc.at)
			if tc.alter != "" {
				w.exec(tc.alter, w.tenant, f.SourceID)
			}
			got, err := w.s.Retirement(w.ctx, w.moves, w.tenant, pid)
			if err != nil || len(got.Authorities) != 1 {
				t.Fatalf("preview: %+v %v", got, err)
			}
			for _, c := range got.Authorities[0].Criteria {
				if c.Name == "no_templates_published" {
					if c.Met || c.Step == "" || got.Authorities[0].Ready {
						t.Errorf("incomplete observation passed: %+v", c)
					}
					return
				}
			}
			t.Fatal("missing template publication criterion")
		})
	}
	refusedWith(t, w.s.Retire(as(w.ctx, "operator"), w.moves, w.tenant, pid, RetireRequest{ForestID: f.ID, Authority: configA}), "cannot be retired yet")
}
