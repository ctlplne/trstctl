// SPDX-License-Identifier: BUSL-1.1
package audit_test

import (
	"testing"

	"trstctl.com/trstctl/internal/audit"
)

// A large selection exports as parts: each starts after the last record of the
// one before and verifies from that part's chain head, filtered or not.
func TestExportPartsJoinByChainHead(t *testing.T) {
	log := openLog(t)
	for i := 0; i < 7; i++ {
		appendEvent(t, log, tenantA, "certificate.recorded")
		appendEvent(t, log, tenantA, "owner.created")
	}
	svc := newService(t, log)
	for name, base := range map[string]audit.Query{
		"unfiltered": {TenantID: tenantA},
		"filtered":   {TenantID: tenantA, Types: []string{"certificate.recorded"}},
	} {
		t.Run(name, func(t *testing.T) {
			var heads []string
			var total int
			q := base
			q.Limit = 3
			for {
				_, bundle, err := svc.ExportWithBundle(t.Context(), q)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := audit.VerifyChainFrom(bundle.PrevHash, bundle.Records); err != nil {
					t.Fatalf("part does not verify from its own head: %v", err)
				}
				if len(heads) > 0 && bundle.PrevHash != heads[len(heads)-1] {
					t.Fatalf("part continues %q, want the previous head %q", bundle.PrevHash, heads[len(heads)-1])
				}
				heads = append(heads, bundle.ChainHead)
				total += len(bundle.Records)
				if len(bundle.Records) < q.Limit {
					break
				}
				q.AfterSequence = bundle.Records[len(bundle.Records)-1].Sequence
				q.ChainFrom = bundle.ChainHead
			}
			if want := map[string]int{"unfiltered": 14, "filtered": 7}[name]; total != want {
				t.Fatalf("parts hold %d records, want %d", total, want)
			}
		})
	}
}
