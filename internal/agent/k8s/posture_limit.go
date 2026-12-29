// SPDX-License-Identifier: BUSL-1.1

package k8s

import (
	"sort"
)

// MaxPostureResources is how many objects one section of a report may list. The control
// plane refuses a longer list.
const MaxPostureResources = 2000

// postureEntryOverhead is what the field names and punctuation of one listed object add to the
// lengths of its values on the wire. It is a little more than the real figure.
const postureEntryOverhead = 140

// Bytes of a report that its sections share. The event log keeps a report as base64 and accepts
// one megabyte for an event, and the control plane refuses a report over 744 KiB. These budgets
// keep a report that is recorded in full under that, however long the names are.
const (
	postureReportBytes = 640 << 10
	postureCSRBytes    = 96 << 10
	postureBundleBytes = 48 << 10
)

// postureBudgets divides the report's bytes among its sections. The signing requests and the
// trust bundles keep to a small share, and what they do not use goes to the others. Of the
// rest, the certificate requests and the native certificates get what they use, up to half
// each, and the one that needs more gets what the other leaves.
func postureBudgets(held map[string][]PostureResource) map[string]int {
	demand := func(name string) int {
		size := 0
		for _, resource := range held[name] {
			size += postureEntryBytes(resource)
		}
		return size
	}
	csr, bundles := min(demand(sectionCSR), postureCSRBytes), min(demand(sectionBundles), postureBundleBytes)
	rest := postureReportBytes - csr - bundles
	requests, native := demand(sectionRequests), demand(sectionCertificates)
	budgets := map[string]int{sectionCSR: postureCSRBytes, sectionBundles: postureBundleBytes}
	switch {
	case requests+native <= rest:
		budgets[sectionRequests], budgets[sectionCertificates] = rest, rest
	case requests <= rest/2:
		budgets[sectionRequests], budgets[sectionCertificates] = requests, rest-requests
	case native <= rest/2:
		budgets[sectionRequests], budgets[sectionCertificates] = rest-native, native
	default:
		budgets[sectionRequests], budgets[sectionCertificates] = rest/2, rest/2
	}
	return budgets
}

func postureEntryBytes(r PostureResource) int {
	return postureEntryOverhead + len(r.Namespace) + len(r.Name) + len(r.UID) + len(r.ResourceVersion) +
		len(r.State) + len(r.Reason) + len(r.PublicHash) + len(r.ParentUID) + len(r.ParentName)
}

func sortPosture(resources []PostureResource) {
	sort.Slice(resources, func(i, j int) bool {
		if resources[i].Namespace != resources[j].Namespace {
			return resources[i].Namespace < resources[j].Namespace
		}
		return resources[i].Name < resources[j].Name
	})
}

// requestFollows reports whether request a of one Certificate is newer than b: by the
// revision cert-manager wrote on it, else by when it was created.
func requestFollows(a, b PostureResource) bool {
	if a.revision != b.revision && a.revision > 0 && b.revision > 0 {
		return a.revision > b.revision
	}
	if a.created != b.created {
		return a.created > b.created
	}
	return a.Name > b.Name
}

// currentRequests keeps, of the requests of each cert-manager Certificate, the newest ready
// one and every later one that is not ready. Older ones are history: their certificates were
// reported when they were new. A request without a parent is always kept.
func currentRequests(requests []PostureResource) []PostureResource {
	newest := map[string]PostureResource{}
	for _, request := range requests {
		if request.ParentUID == "" || request.State != "ready" {
			continue
		}
		if best, ok := newest[request.ParentUID]; !ok || requestFollows(request, best) {
			newest[request.ParentUID] = request
		}
	}
	kept := make([]PostureResource, 0, len(requests))
	for _, request := range requests {
		best, hasReady := newest[request.ParentUID]
		if request.ParentUID == "" || !hasReady || request.UID == best.UID || (request.State != "ready" && requestFollows(request, best)) {
			kept = append(kept, request)
		}
	}
	return kept
}

func deliveredKey(r PostureResource) string { return r.UID + "/" + r.ResourceVersion }

// limitSection keeps what fits in one report: at most MaxPostureResources objects and the
// section's bytes. It takes first the objects that are not ready, then ready ones that the
// control plane has not acknowledged in this run, then the rest in name order, so that
// repeated reports reach every object and an unchanged cluster sends an unchanged report.
// The second result is how many there were.
func limitSection(resources []PostureResource, delivered map[string]struct{}, budget int) ([]PostureResource, int) {
	total := len(resources)
	size := 0
	for _, resource := range resources {
		size += postureEntryBytes(resource)
	}
	if total <= MaxPostureResources && size <= budget {
		return resources, total
	}
	rank := func(r PostureResource) int {
		if r.State != "ready" {
			return 0
		}
		if _, ok := delivered[deliveredKey(r)]; !ok {
			return 1
		}
		return 2
	}
	ordered := append([]PostureResource(nil), resources...)
	sortPosture(ordered)
	sort.SliceStable(ordered, func(i, j int) bool { return rank(ordered[i]) < rank(ordered[j]) })
	kept := make([]PostureResource, 0, MaxPostureResources)
	used := 0
	for _, resource := range ordered {
		used += postureEntryBytes(resource)
		if len(kept) == MaxPostureResources || used > budget {
			break
		}
		kept = append(kept, resource)
	}
	sortPosture(kept)
	return kept, total
}

// forgetDelivered drops the acknowledgements of objects that are gone or changed.
func forgetDelivered(delivered map[string]struct{}, current []PostureResource) {
	if len(delivered) == 0 {
		return
	}
	now := make(map[string]struct{}, len(current))
	for _, resource := range current {
		now[deliveredKey(resource)] = struct{}{}
	}
	for key := range delivered {
		if _, ok := now[key]; !ok {
			delete(delivered, key)
		}
	}
}
