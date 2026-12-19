// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"strings"
	"testing"
)

func TestSharedExpiryScopeRejectsIncompleteHistory(t *testing.T) {
	first := ExpiryApplicationProof{IdentityID: "a", SuccessorID: "new", ReviewID: "review1", Servers: 3, EvidenceSHA256: strings.Repeat("a", 64)}
	other := ExpiryApplicationProof{IdentityID: "b", SuccessorID: "split", ReviewID: "review2", Servers: 1, EvidenceSHA256: strings.Repeat("b", 64)}
	makeReview := func() ExpiryRecovery {
		r := ExpiryRecovery{IdentityID: first.IdentityID, ReviewID: first.ReviewID, SuccessorID: first.SuccessorID, Servers: 4, Applications: []ExpiryApplicationProof{first, other}}
		r.EvidenceSHA256 = SharedExpiryDigest(r.Applications)
		return r
	}
	valid := makeReview()
	if !valid.validScope("old") {
		t.Fatal("valid joint proof rejected")
	}
	for label, tamper := range map[string]func(*ExpiryRecovery){
		"duplicate":  func(r *ExpiryRecovery) { r.Applications[1].IdentityID = first.IdentityID },
		"incomplete": func(r *ExpiryRecovery) { r.Applications = r.Applications[:1]; r.Servers = 3 },
		"swapped":    func(r *ExpiryRecovery) { r.Applications[0], r.Applications[1] = r.Applications[1], r.Applications[0] },
		"total":      func(r *ExpiryRecovery) { r.Servers-- },
		"anchor":     func(r *ExpiryRecovery) { r.ReviewID = "changed" },
		"same leaf":  func(r *ExpiryRecovery) { r.Applications[1].SuccessorID = "old" },
		"oversize": func(r *ExpiryRecovery) {
			r.Applications[1].Servers = MaxApplicationBackends + 1
			r.Servers = MaxApplicationBackends + 4
		},
		"malformed": func(r *ExpiryRecovery) { r.Applications[1].EvidenceSHA256 = strings.Repeat("z", 64) },
	} {
		t.Run(label, func(t *testing.T) {
			r := makeReview()
			tamper(&r)
			r.EvidenceSHA256 = SharedExpiryDigest(r.Applications)
			if r.validScope("old") {
				t.Fatal("invalid scope accepted")
			}
		})
	}
	valid.Applications[1].ReviewID = "changed"
	if valid.validScope("old") {
		t.Fatal("mismatched aggregate accepted")
	}
}
