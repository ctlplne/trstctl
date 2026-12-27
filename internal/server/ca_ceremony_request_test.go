// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"reflect"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/api"
)

// An approved ceremony keeps the request that started it, so that whoever carries it out types
// nothing again, and the approval of a CA with an organization covers the organization.
func TestCeremonyReviewKeepsTheApprovedRequest(t *testing.T) {
	spec := api.CASpec{CommonName: "Root", Organization: "Quillon", MaxPathLen: 1, TTLSeconds: 3600, PermittedDNSDomains: []string{"b.test", "a.test"}}
	request := api.CACeremonyStartRequest{Operation: "create_root", Threshold: 2, Spec: spec}
	review := ceremonyReview(withApprovedRequest(reviewedSettings(spec), request))
	if review == nil || review.Organization != "Quillon" || review.ApprovedRequest == nil || !reflect.DeepEqual(review.ApprovedRequest.Spec.PermittedDNSDomains, spec.PermittedDNSDomains) || review.ApprovedRequest.Spec.Organization != spec.Organization {
		t.Fatalf("review: %+v", review)
	}
	approved, err := hierarchyPurpose("create_root", "", review.ApprovedRequest.Spec)
	if err != nil {
		t.Fatal(err)
	}
	spec.Organization = "Other"
	if other, err := hierarchyPurpose("create_root", "", spec); err != nil || other == approved {
		t.Fatalf("the approval does not cover the organization: %v", err)
	}

	long := request
	long.CSRPem = strings.Repeat("a", maxReviewedCASettings)
	if short := ceremonyReview(withApprovedRequest(reviewedSettings(spec), long)); short == nil || short.ApprovedRequest != nil || short.CommonName != "Root" {
		t.Fatalf("a long request must be left out, not refused: %+v", short)
	}
}
