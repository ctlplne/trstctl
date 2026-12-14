// SPDX-License-Identifier: BUSL-1.1

package switchkit

import (
	"strings"
	"testing"
)

func TestExpiredHistoryIsReviewedOnce(t *testing.T) {
	fp := fingerprintOf(120)
	row := fp + ",2021-01-01,team@example.test,orders"
	data := []byte("fingerprint_sha256,not_after,owner_email,application\n" + row + "\n" + row + "\nnot-a-fingerprint,2021-01-01,,\n")
	rows, err := Parse(data, nil)
	if err != nil {
		t.Fatal(err)
	}
	r := Map(rows, nil, now)
	if len(r.Items) != 3 || r.Counts[OutcomeExpired] != 1 || r.Counts[OutcomeDuplicate] != 1 || r.Counts[OutcomeUnparseable] != 1 {
		t.Fatalf("expired, duplicate and invalid rows must stay distinct: %v", r.Counts)
	}
	first := r.Items[0]
	if first.NotAfter.IsZero() || first.NotAfter.After(now) || !strings.Contains(first.Reason, "2021-01-01") || first.SourceRoute == nil || !first.SourceRoute.InventoryOnly || r.Items[1].DuplicateOf != first.Row {
		t.Fatalf("expired row missing historical restriction or duplicate linkage: %+v", r.Items)
	}
	if len(r.Owners) != 1 || !r.Owners[0].Create || r.Owners[0].Rows != 1 {
		t.Fatalf("expired owner was not reviewed once: %+v", r.Owners)
	}
	before := r.Digest
	r.MarkKnown(map[string]string{fp: "00000000-0000-4000-8000-000000000001"})
	if r.Digest == before || r.Known != 1 || r.Items[0].KnownCertificateID == "" || r.Items[1].KnownCertificateID != "" {
		t.Fatalf("existing expired inventory not bound to primary row: %+v", r.Items)
	}
}

func TestExpiredHistoryDoesNotOverrideSourceRestrictions(t *testing.T) {
	fp := fingerprintOf(121)
	for _, conflict := range []string{"2021-01-01,revoked", "2021-01-01,suspended", "2031-01-01,active"} {
		for _, reverse := range []bool{false, true} {
			first, second := "2021-01-01,active", conflict
			if reverse {
				first, second = second, first
			}
			csv := "fingerprint_sha256,not_after,certificate_status,owner_email\n" + fp + "," + first + ",ops@example.test\n" + fp + "," + second + ",ops@example.test\n"
			rows, err := Parse([]byte(csv), nil)
			if err != nil {
				t.Fatal(err)
			}
			r := Map(rows, nil, now)
			if r.Counts[OutcomeWithheld] != 2 || len(r.Owners) != 0 {
				t.Errorf("%s vs %s must be withheld pending review, got %v and %d owners", first, second, r.Counts, len(r.Owners))
			}
		}
	}
}
