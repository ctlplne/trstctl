// SPDX-License-Identifier: BUSL-1.1

package k8s

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func request(name, parent, state, created string, revision int64) PostureResource {
	r := PostureResource{Namespace: "apps", Name: name, UID: "uid-" + name, ResourceVersion: "1", State: state, Reason: "signed", created: created, revision: revision}
	if parent != "" {
		r.ParentUID, r.ParentName = "uid-"+parent, parent
	}
	if state == "ready" {
		r.PublicHash = strings.Repeat("a", 64)
	}
	return r
}

func names(resources []PostureResource) string {
	out := make([]string, 0, len(resources))
	for _, r := range resources {
		out = append(out, r.Name)
	}
	return strings.Join(out, ",")
}

func TestCurrentRequestsKeepNewestReadyAndLaterUnready(t *testing.T) {
	requests := []PostureResource{
		request("web-1", "web", "ready", "2026-01-01T00:00:00Z", 1),
		request("web-2", "web", "ready", "2026-02-01T00:00:00Z", 2),
		request("web-3", "web", "ready", "2026-03-01T00:00:00Z", 3),
		request("web-4", "web", "failed", "2026-04-01T00:00:00Z", 4),
		request("web-0", "web", "pending", "2025-12-01T00:00:00Z", 0), // older than a ready one: history
		request("db-1", "db", "failed", "2026-01-01T00:00:00Z", 1),
		request("db-2", "db", "pending", "2026-02-01T00:00:00Z", 2),
		request("orphan-1", "", "ready", "2026-01-01T00:00:00Z", 0),
		request("orphan-2", "", "ready", "2026-02-01T00:00:00Z", 0),
		// No revision annotation: the creation time orders them.
		request("api-a", "api", "ready", "2026-05-01T00:00:00Z", 0),
		request("api-b", "api", "ready", "2026-06-01T00:00:00Z", 0),
	}
	got := names(currentRequests(requests))
	for _, want := range []string{"web-3", "web-4", "db-1", "db-2", "orphan-1", "orphan-2", "api-b"} {
		if !strings.Contains(got+",", want+",") {
			t.Errorf("%s missing from %s", want, got)
		}
	}
	for _, gone := range []string{"web-1", "web-2", "web-0", "api-a"} {
		if strings.Contains(got+",", gone+",") {
			t.Errorf("%s is history and must not be reported: %s", gone, got)
		}
	}
}

func readyEntries(n int, prefix string) []PostureResource {
	out := make([]PostureResource, 0, n)
	for i := range n {
		out = append(out, PostureResource{Namespace: "apps", Name: fmt.Sprintf("%s-%05d", prefix, i), UID: fmt.Sprintf("uid-%s-%05d", prefix, i), ResourceVersion: "7", State: "ready", Reason: "signed", PublicHash: strings.Repeat("b", 64)})
	}
	return out
}

func TestLimitSectionReachesEveryObjectAndStaysStable(t *testing.T) {
	all := readyEntries(5000, "cert")
	failed := PostureResource{Namespace: "apps", Name: "zzz-broken", UID: "uid-broken", ResourceVersion: "9", State: "failed", Reason: "denied"}
	all = append(all, failed)
	delivered := map[string]struct{}{}
	seen := map[string]bool{}
	for report := 1; report <= 4; report++ {
		kept, total := limitSection(all, delivered, postureReportBytes)
		if total != len(all) || len(kept) > MaxPostureResources {
			t.Fatalf("report %d: total %d, kept %d", report, total, len(kept))
		}
		if kept[len(kept)-1].Name != "zzz-broken" && report == 1 {
			// kept is sorted by name; the failed object must be there whatever its name.
			found := false
			for _, r := range kept {
				found = found || r.UID == "uid-broken"
			}
			if !found {
				t.Fatal("the object that is not ready was left out of the first report")
			}
		}
		for _, r := range kept {
			seen[r.UID] = true
			if r.State == "ready" {
				delivered[deliveredKey(r)] = struct{}{}
			}
		}
		if report == 3 && len(seen) != len(all) {
			t.Fatalf("after three reports %d of %d objects are known", len(seen), len(all))
		}
	}
	first, _ := limitSection(all, delivered, postureReportBytes)
	second, _ := limitSection(all, delivered, postureReportBytes)
	a, _ := json.Marshal(first)
	b, _ := json.Marshal(second)
	if string(a) != string(b) {
		t.Fatal("a cluster that did not change must send the same report again")
	}
}

// worstResource has the longest values that Kubernetes and the control plane allow.
func worstResource(i int, withParent bool) PostureResource {
	label := strings.Repeat("a", 60)
	name := fmt.Sprintf("%s.%s.%s.%s%05d", label, label, label, strings.Repeat("b", 55), i)
	r := PostureResource{
		Namespace: strings.Repeat("n", 63), Name: name, UID: fmt.Sprintf("%0128d", i), ResourceVersion: strings.Repeat("9", 128),
		State: "ready", Reason: "signed", PublicHash: strings.Repeat("c", 64),
	}
	if withParent {
		r.ParentUID, r.ParentName = fmt.Sprintf("p%0127d", i), name
	}
	return r
}

func TestLimitSectionHoldsLongNamesToTheByteBudget(t *testing.T) {
	held := map[string][]PostureResource{}
	for _, name := range []string{sectionCSR, sectionBundles, sectionRequests, sectionCertificates} {
		for i := range 3000 {
			held[name] = append(held[name], worstResource(i, name == sectionRequests))
		}
	}
	budgets := postureBudgets(held)
	// The served test of a report at its limit sends these counts.
	want := map[string]int{sectionCSR: 126, sectionBundles: 63, sectionRequests: 221, sectionCertificates: 326}
	totalBytes := 0
	for name, resources := range held {
		kept, total := limitSection(resources, nil, budgets[name])
		if total != 3000 || len(kept) == 0 || len(kept) >= 3000 {
			t.Fatalf("%s: kept %d of %d", name, len(kept), total)
		}
		encoded, _ := json.Marshal(wireResources(kept))
		totalBytes += len(encoded)
		if len(kept) != want[name] {
			t.Errorf("%s lists %d of the longest objects, and the served test sends %d", name, len(kept), want[name])
		}
	}
	if totalBytes > postureReportBytes {
		t.Fatalf("four sections at their limit are %d bytes, over what one event can carry", totalBytes)
	}
}

// wireResources has the JSON names that travel to the control plane.
func wireResources(resources []PostureResource) []map[string]string {
	out := make([]map[string]string, 0, len(resources))
	for _, r := range resources {
		out = append(out, map[string]string{
			"namespace": r.Namespace, "name": r.Name, "uid": r.UID, "resource_version": r.ResourceVersion, "state": r.State,
			"reason": r.Reason, "public_hash": r.PublicHash, "parent_uid": r.ParentUID, "parent_name": r.ParentName,
		})
	}
	return out
}

func TestPostureReportSaysTooMany(t *testing.T) {
	synced := func() *informer {
		inf := newInformer(nil, "", "", nil)
		inf.synced, inf.installed = true, true
		return inf
	}
	rt := &controllerRuntime{
		csrs: synced(), requests: synced(), certificates: synced(), bundles: synced(), issuersSynced: true,
		posture:   map[string]map[string]PostureResource{sectionCertificates: {}},
		failing:   map[string]map[string]bool{},
		delivered: map[string]map[string]struct{}{sectionCertificates: {}},
	}
	for _, r := range readyEntries(2500, "cert") {
		rt.posture[sectionCertificates][r.Namespace+"/"+r.Name] = r
	}
	report := rt.postureReport()
	section := report.NativeCertificates
	if section.Complete || section.FailureCode != "too_many" || section.Total != 2500 || len(section.Resources) != MaxPostureResources {
		t.Fatalf("section = complete %v, %q, total %d, %d listed", section.Complete, section.FailureCode, section.Total, len(section.Resources))
	}
	if !report.CertificateSigning.Complete || report.CertificateSigning.Total != 0 {
		t.Fatalf("a short section must stay complete: %+v", report.CertificateSigning)
	}
	rt.opts.Report = func(context.Context, ControllerPostureReport) error { return nil }
	rt.report(context.Background())
	if len(rt.delivered[sectionCertificates]) != MaxPostureResources {
		t.Fatalf("delivered %d objects", len(rt.delivered[sectionCertificates]))
	}
	next := rt.postureReport().NativeCertificates
	last := next.Resources[len(next.Resources)-1]
	if last.Name != "cert-02499" {
		t.Fatalf("the second report must reach the objects the first left out, but ends at %s", last.Name)
	}
}
