// SPDX-License-Identifier: BUSL-1.1

package server

import "trstctl.com/trstctl/internal/tenantview"

// agentJobRow is the outbox row behind a job ID a test holds. An agent is
// handed the tenant's scrambling of the row ID (M0067), so a test that claimed
// a job and then reads or changes its row directly turns the ID back first.
// A test database's row IDs are small and a scrambled ID is a 52-bit number,
// so an ID below 2^32 is taken to be a row ID already: helpers shared by tests
// that hold either kind can call this on both.
func agentJobRow(tenantID string, id int64) int64 {
	if id < 1<<32 {
		return id
	}
	if row, ok := tenantview.UnmaskID(tenantID, tenantview.OutboxID, id); ok {
		return row
	}
	return id
}
