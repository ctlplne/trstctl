// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"testing"

	"trstctl.com/trstctl/internal/tenantview"
)

// The API shows a tenant a keyed, per-tenant stand-in for an outbox row ID
// (C0543, M0067); the store and the agent protocol use the row ID itself.
// These helpers cross that line in tests.

// shownOutboxID is the ID the API shows tenantID for outbox row raw.
func shownOutboxID(tenantID string, raw int64) int64 {
	return tenantview.MaskID(tenantID, tenantview.OutboxID, raw)
}

// rawOutboxID is the outbox row an API-shown ID stands for.
func rawOutboxID(t *testing.T, tenantID string, shown int64) int64 {
	t.Helper()
	raw, ok := tenantview.UnmaskID(tenantID, tenantview.OutboxID, shown)
	if !ok {
		t.Fatalf("%d is not an outbox ID the API showed tenant %s", shown, tenantID)
	}
	return raw
}
