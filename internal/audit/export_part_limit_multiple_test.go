// SPDX-License-Identifier: BUSL-1.1

package audit_test

import (
	"testing"

	"trstctl.com/trstctl/internal/audit"
)

// A split export of an unfiltered log whose size is a multiple of the part limit ends with an
// empty part that continues the chain head of the part before it.
func TestSplitExportEndingAtAMultipleOfTheLimitJoinsItsLastPart(t *testing.T) {
	log := openLog(t)
	for i := 0; i < 6; i++ {
		appendEvent(t, log, tenantA, "certificate.recorded")
	}
	svc := newService(t, log)
	q := audit.Query{TenantID: tenantA, Limit: 3}
	head := ""
	for part := 1; part <= 3; part++ {
		_, bundle, err := svc.ExportWithBundle(t.Context(), q)
		if err != nil {
			t.Fatal(err)
		}
		if part > 1 && bundle.PrevHash != head {
			t.Fatalf("part %d starts at %q, want the head %q of the part before it", part, bundle.PrevHash, head)
		}
		head = bundle.ChainHead
		if n := len(bundle.Records); n > 0 {
			q.AfterSequence = bundle.Records[n-1].Sequence
		}
		q.ChainFrom = bundle.ChainHead
	}
}
