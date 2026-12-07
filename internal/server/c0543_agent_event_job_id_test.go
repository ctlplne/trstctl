// SPDX-License-Identifier: BUSL-1.1

package server

import "testing"

// C0543, M0067: an agent audit event is hashed into the tenant's audit chain,
// so its job ID must already be the tenant's scrambled form when it is written.
// Another tenant's jobs move the row counter between this tenant's rows; the
// number the tenant reads must not show how far.
func TestC0543AgentAuditEventShowsScrambledJobIDOnly(t *testing.T) {
	const tenantA, tenantB = "11111111-1111-4111-8111-111111110543", "22222222-2222-4222-8222-222222220543"
	first := maskedAgentEventData(tenantA, map[string]any{"agent": "a", "job_id": int64(100), "kind": "k"})
	// Tenant B enqueued 4000 jobs between tenant A's two rows.
	second := maskedAgentEventData(tenantA, map[string]any{"agent": "a", "job_id": int64(4101)})
	one, two := first["job_id"].(int64), second["job_id"].(int64)
	if one == 100 || two == 4101 || two-one == 4001 || one < 1<<32 {
		t.Fatalf("job IDs %d, %d leak the row counter", one, two)
	}
	if got := maskedAgentEventData(tenantB, map[string]any{"job_id": int64(100)})["job_id"]; got == one {
		t.Fatalf("another tenant sees the same ID %v for the same row", got)
	}
	if first["kind"] != "k" || first["agent"] != "a" {
		t.Fatalf("other fields changed: %v", first)
	}
	// The caller's map is not changed, and a payload without a job is passed on.
	src := map[string]any{"job_id": int64(7)}
	_ = maskedAgentEventData(tenantA, src)
	if src["job_id"] != int64(7) {
		t.Fatal("caller's payload was modified")
	}
	if got := maskedAgentEventData(tenantA, map[string]any{"agent": "a"}); len(got) != 1 {
		t.Fatalf("payload without a job changed: %v", got)
	}
	// The unscrambled number an agent sends back still maps to the row.
	if row, ok := agentJobRow2(tenantA, one); !ok || row != 100 {
		t.Fatalf("scrambled ID does not come back to its row: %d %v", row, ok)
	}
}

func agentJobRow2(tenantID string, wire int64) (int64, bool) {
	scoped, ok := agentJobRequest(tenantID, &struct{ J int64 }{wire}, func(r *struct{ J int64 }) *int64 { return &r.J })
	if !ok {
		return 0, false
	}
	return scoped.J, true
}
