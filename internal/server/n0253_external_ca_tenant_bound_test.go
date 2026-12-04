// SPDX-License-Identifier: BUSL-1.1

package server

import "testing"

// N0253: an authority without a tenant is usable by no tenant, so the
// tenant-free provider idempotency key can never be shared across tenants.
func TestN0253UnboundExternalCAIsUsableByNoTenant(t *testing.T) {
	shared := externalCAEntry{}
	for _, tenant := range []string{"", "tenant-a", "tenant-b"} {
		if shared.boundTo(tenant) {
			t.Fatalf("authority without a tenant is bound to %q", tenant)
		}
	}
	bound := externalCAEntry{tenantID: "tenant-a"}
	if !bound.boundTo("tenant-a") || bound.boundTo("tenant-b") {
		t.Fatal("a tenant-bound authority must serve only its tenant")
	}
}
