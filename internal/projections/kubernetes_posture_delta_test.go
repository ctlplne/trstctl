// SPDX-License-Identifier: BUSL-1.1

package projections_test

import (
	"fmt"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

func postureCert(name, version string) projections.KubernetesPostureResource {
	return projections.KubernetesPostureResource{
		Namespace: "apps", Name: name, UID: "uid-" + name, ResourceVersion: version, State: "ready", Reason: "signed",
		PublicHash: fmt.Sprintf("%064x", len(name)*1000+len(version)+int(name[len(name)-1])*7), ParentUID: "parent-" + name, ParentName: name + "-cert",
	}
}

func storeResources(in []projections.KubernetesPostureResource) []store.KubernetesPostureResource {
	out := make([]store.KubernetesPostureResource, 0, len(in))
	for _, r := range in {
		out = append(out, store.KubernetesPostureResource(r))
	}
	return out
}

func nativeCert(name string) projections.KubernetesPostureResource {
	r := postureCert(name, "1")
	r.ParentUID, r.ParentName = "", ""
	return r
}

func postureDigest(in []projections.KubernetesPostureResource) string {
	return store.KubernetesPostureListDigest(storeResources(in))
}

// postureReports are the reports of one cluster that the control plane records: the first in
// full by an earlier version, then differences, one of them for a list that is not the
// recorded one, and a full list again.
func postureReports() []projections.KubernetesControllerPostureReported {
	a, b, b2, c, d, e, f := postureCert("a", "1"), postureCert("b", "1"), postureCert("b", "2"), postureCert("c", "1"), postureCert("d", "1"), postureCert("e", "1"), postureCert("f", "1")
	none := projections.KubernetesPostureSection{Complete: true, Resources: []projections.KubernetesPostureResource{}}
	base := func(id string) projections.KubernetesControllerPostureReported {
		return projections.KubernetesControllerPostureReported{
			ReportID: "33333333-3333-4333-8333-" + id, AgentID: "44444444-4444-4444-8444-444444444444",
			ClusterID: "sha256:" + strings.Repeat("a", 64), ReconcileIntervalSeconds: 30, CertificateSigning: none, TrustBundles: none,
		}
	}
	section := func(complete bool, code string, resources ...projections.KubernetesPostureResource) *projections.KubernetesPostureSection {
		return &projections.KubernetesPostureSection{Complete: complete, FailureCode: code, Resources: resources}
	}
	deltaOf := func(base []projections.KubernetesPostureResource, changed []projections.KubernetesPostureResource, gone ...string) *projections.KubernetesPostureSection {
		if gone == nil {
			gone = []string{}
		}
		return &projections.KubernetesPostureSection{Complete: true, Resources: []projections.KubernetesPostureResource{},
			Delta: &projections.KubernetesPostureDelta{BaseDigest: postureDigest(base), Changed: changed, Gone: gone}}
	}
	r1 := base("000000000001")
	r1.CertificateRequests = section(true, "", a, b, c)
	r1.NativeCertificates = section(true, "")
	r2 := base("000000000002")
	r2.CertificateRequests = deltaOf([]projections.KubernetesPostureResource{a, b, c}, []projections.KubernetesPostureResource{b2, d}, c.UID)
	r2.NativeCertificates = section(true, "")
	r3 := base("000000000003")
	r3.CertificateRequests = deltaOf([]projections.KubernetesPostureResource{a, b2, d}, []projections.KubernetesPostureResource{e})
	r3.NativeCertificates = section(true, "")
	// This one is for a list that the cluster does not hold (a, b2, d, e is recorded).
	r4 := base("000000000004")
	r4.CertificateRequests = deltaOf([]projections.KubernetesPostureResource{a, b, c}, []projections.KubernetesPostureResource{f}, a.UID)
	r4.NativeCertificates = section(true, "")
	r5 := base("000000000005")
	r5.CertificateRequests = section(true, "", a, b2, d, e, f)
	r5.NativeCertificates = section(true, "")
	for _, r := range []*projections.KubernetesControllerPostureReported{&r2, &r3, &r4, &r5} {
		r.FullDigest = strings.Repeat("0", 63) + r.ReportID[len(r.ReportID)-1:]
	}
	return []projections.KubernetesControllerPostureReported{r1, r2, r3, r4, r5}
}

func dumpKubernetesPosture(t *testing.T, s *store.Store) string {
	t.Helper()
	var out strings.Builder
	rows, err := s.SystemPool().Query(t.Context(), `SELECT capability, report_id::text, reconcile_complete, failure_code, coalesce(total_resources, 0),
	        (SELECT string_agg(r->>'name' || '@' || (r->>'resource_version'), ',' ORDER BY r->>'name') FROM jsonb_array_elements(resources) r),
	        event_sequence, reported_at, full_recorded_at IS NULL FROM kubernetes_controller_posture ORDER BY capability`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var capability, report, code string
		var complete, noFull bool
		var total int
		var names *string
		var sequence int64
		var at any
		if err := rows.Scan(&capability, &report, &complete, &code, &total, &names, &sequence, &at, &noFull); err != nil {
			t.Fatal(err)
		}
		list := ""
		if names != nil {
			list = *names
		}
		fmt.Fprintf(&out, "%s %s complete=%v %q total=%d [%s] seq=%d at=%v nofull=%v\n", capability, report[len(report)-4:], complete, code, total, list, sequence, at, noFull)
	}
	rows.Close()
	prov, err := s.SystemPool().Query(t.Context(), `SELECT request_name, fingerprint, report_id::text, event_sequence FROM kubernetes_certificate_provenance ORDER BY request_name, fingerprint`)
	if err != nil {
		t.Fatal(err)
	}
	defer prov.Close()
	for prov.Next() {
		var name, fingerprint, report string
		var sequence int64
		if err := prov.Scan(&name, &fingerprint, &report, &sequence); err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&out, "provenance %s %.6s %s %d\n", name, fingerprint[58:], report[len(report)-4:], sequence)
	}
	return out.String()
}

// A difference is applied to the list that has its digest, and marks the section not_reconciled
// otherwise; a replay, a restore from a snapshot taken in the middle, and a rebuild give the rows
// that recording live gave.
func TestKubernetesPostureDeltaReplaysLikeItWasRecorded(t *testing.T) {
	s, log := newStore(t), openLog(t)
	ctx := t.Context()
	p := projections.New(s)
	mustAppend(t, log, events.Event{Type: projections.EventTenantRegistered, TenantID: tenantA, Data: tenantRegistered("Posture deltas")})
	reports := postureReports()
	record := func(i int) {
		t.Helper()
		version := projections.KubernetesPostureDeltaSchemaVersion
		if i == 0 {
			version = 1
		}
		payload, err := projections.MarshalKubernetesPostureReport(reports[i])
		if err != nil {
			t.Fatalf("report %d: %v", i+1, err)
		}
		mustAppend(t, log, events.Event{TenantID: tenantA, Type: projections.EventKubernetesControllerPostureReported, SchemaVersion: version, Data: payload})
		if err := p.ProjectCatchUp(ctx, log); err != nil {
			t.Fatalf("report %d: %v", i+1, err)
		}
	}
	row := func(capability string) string {
		for _, line := range strings.Split(dumpKubernetesPosture(t, s), "\n") {
			if strings.HasPrefix(line, capability+" ") {
				return line
			}
		}
		return ""
	}
	requests := store.KubernetesPostureCertManagerRequests
	record(0)
	record(1)
	if got := row(requests); !strings.Contains(got, "[a@1,b@2,d@1]") || !strings.Contains(got, "complete=true") || !strings.Contains(got, "nofull=false") {
		t.Fatalf("after a delta: %s", got)
	}
	if _, err := p.Snapshot(ctx); err != nil {
		t.Fatal(err)
	}
	record(2)
	if got := row(requests); !strings.Contains(got, "[a@1,b@2,d@1,e@1]") {
		t.Fatalf("after a second delta: %s", got)
	}
	record(3)
	if got := row(requests); !strings.Contains(got, `complete=false "not_reconciled"`) || !strings.Contains(got, "[a@1,b@2,d@1,e@1]") || !strings.Contains(got, "nofull=true") {
		t.Fatalf("a delta for another list must mark the section not_reconciled and keep the list: %s", got)
	}
	record(4)
	if got := row(requests); !strings.Contains(got, "complete=true") || !strings.Contains(got, "[a@1,b@2,d@1,e@1,f@1]") || !strings.Contains(got, "nofull=false") {
		t.Fatalf("a full list must replace it: %s", got)
	}
	live := dumpKubernetesPosture(t, s)
	// Provenance is written for the entries an event carries, and only for those.
	for _, want := range []string{"provenance b ", "provenance e ", "provenance f "} {
		if !strings.Contains(live, want) {
			t.Fatalf("no provenance row %q:\n%s", want, live)
		}
	}
	if strings.Count(live, "provenance a ") != 1 || strings.Count(live, "provenance d ") != 1 {
		t.Fatalf("an object that no later event carried must keep its row and get no second one:\n%s", live)
	}

	truncateReadModelAndCheckpoint(t, s)
	if restored, err := p.RestoreFromSnapshot(ctx, log); err != nil || !restored {
		t.Fatalf("snapshot restore: restored=%v err=%v", restored, err)
	}
	if got := dumpKubernetesPosture(t, s); got != live {
		t.Fatalf("restoring a snapshot taken in the middle gave other rows\nlive:\n%s\nrestored:\n%s", live, got)
	}
	if err := p.Rebuild(ctx, log); err != nil {
		t.Fatal(err)
	}
	if got := dumpKubernetesPosture(t, s); got != live {
		t.Fatalf("a rebuild gave other rows\nlive:\n%s\nrebuilt:\n%s", live, got)
	}
}

func TestKubernetesPostureDeltaNeedsItsSchemaVersion(t *testing.T) {
	s, log := newStore(t), openLog(t)
	reports := postureReports()
	payload, err := projections.MarshalKubernetesPostureReport(reports[1])
	if err != nil {
		t.Fatal(err)
	}
	ev, err := log.Append(t.Context(), events.Event{TenantID: tenantA, Type: projections.EventKubernetesControllerPostureReported, SchemaVersion: 1, Data: payload})
	if err != nil {
		t.Fatal(err)
	}
	if err := projections.New(s).Apply(t.Context(), ev); err == nil || !strings.Contains(err.Error(), "delta") {
		t.Fatalf("a report of schema version 1 with a delta was applied: %v", err)
	}
}

func TestKubernetesPostureContractTooManyAndDeltas(t *testing.T) {
	report := func(mutate func(*projections.KubernetesControllerPostureReported)) error {
		r := postureReports()[0]
		mutate(&r)
		_, err := projections.MarshalKubernetesPostureReport(r)
		return err
	}
	if err := report(func(r *projections.KubernetesControllerPostureReported) {
		r.NativeCertificates = &projections.KubernetesPostureSection{FailureCode: "too_many", Total: 2500, Resources: []projections.KubernetesPostureResource{nativeCert("a")}}
	}); err != nil {
		t.Fatalf("too_many with a total was refused: %v", err)
	}
	for name, mutate := range map[string]func(*projections.KubernetesControllerPostureReported){
		"too_many without a total": func(r *projections.KubernetesControllerPostureReported) {
			r.NativeCertificates = &projections.KubernetesPostureSection{FailureCode: "too_many"}
		},
		"a total that lists everything": func(r *projections.KubernetesControllerPostureReported) {
			r.NativeCertificates = &projections.KubernetesPostureSection{FailureCode: "too_many", Total: 1, Resources: []projections.KubernetesPostureResource{nativeCert("a")}}
		},
		"a total of a failed reconcile": func(r *projections.KubernetesControllerPostureReported) {
			r.NativeCertificates = &projections.KubernetesPostureSection{FailureCode: "reconcile_failed", Total: 5}
		},
		"a delta of signing requests": func(r *projections.KubernetesControllerPostureReported) {
			r.CertificateSigning = projections.KubernetesPostureSection{Complete: true, Resources: []projections.KubernetesPostureResource{},
				Delta: &projections.KubernetesPostureDelta{BaseDigest: strings.Repeat("a", 64), Changed: []projections.KubernetesPostureResource{}, Gone: []string{}}}
		},
		"a delta next to a list": func(r *projections.KubernetesControllerPostureReported) {
			r.NativeCertificates = &projections.KubernetesPostureSection{Complete: true, Resources: []projections.KubernetesPostureResource{nativeCert("a")},
				Delta: &projections.KubernetesPostureDelta{BaseDigest: strings.Repeat("a", 64), Changed: []projections.KubernetesPostureResource{}, Gone: []string{}}}
		},
		"a delta without a digest": func(r *projections.KubernetesControllerPostureReported) {
			r.NativeCertificates = &projections.KubernetesPostureSection{Complete: true, Resources: []projections.KubernetesPostureResource{},
				Delta: &projections.KubernetesPostureDelta{BaseDigest: "x", Changed: []projections.KubernetesPostureResource{}, Gone: []string{}}}
		},
	} {
		if err := report(mutate); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestKubernetesPostureTooManyIsRecordedWithItsTotal(t *testing.T) {
	s, log := newStore(t), openLog(t)
	report := postureReports()[0]
	report.NativeCertificates = &projections.KubernetesPostureSection{FailureCode: "too_many", Total: 2500, Resources: []projections.KubernetesPostureResource{nativeCert("a")}}
	payload, err := projections.MarshalKubernetesPostureReport(report)
	if err != nil {
		t.Fatal(err)
	}
	ev, err := log.Append(t.Context(), events.Event{TenantID: tenantA, Type: projections.EventKubernetesControllerPostureReported, SchemaVersion: projections.KubernetesPostureDeltaSchemaVersion, Data: payload})
	if err != nil {
		t.Fatal(err)
	}
	if err := projections.New(s).Apply(t.Context(), ev); err != nil {
		t.Fatal(err)
	}
	rows, err := s.ListKubernetesControllerPosture(t.Context(), tenantA, store.KubernetesPostureNativeCertificates)
	if err != nil || len(rows) != 1 || rows[0].ReconcileComplete || rows[0].FailureCode != "too_many" || rows[0].Total != 2500 || len(rows[0].Resources) != 1 {
		t.Fatalf("rows = %+v err=%v", rows, err)
	}
	complete, err := s.ListKubernetesControllerPosture(t.Context(), tenantA, store.KubernetesPostureCertManagerRequests)
	if err != nil || len(complete) != 1 || complete[0].Total != 0 || !complete[0].ReconcileComplete {
		t.Fatalf("a section that lists everything has no total: %+v err=%v", complete, err)
	}
}
