// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"slices"
	"testing"

	"trstctl.com/trstctl/internal/store"
)

// A certificate of a workload is named by its identity and says what it may do;
// it is not a fingerprint.
func TestWorkloadCertificatesAreNamedByTheirIdentity(t *testing.T) {
	const id = "spiffe://example.test/payments"
	name, may, ok := workloadCertificateName(store.Certificate{SANs: []string{id}})
	if !ok || name != id || len(may) != 1 {
		t.Fatalf("workload certificate = %q %v %t", name, may, ok)
	}
	name, may, ok = workloadCertificateName(store.Certificate{SANs: []string{id}, BrokerIssuance: &store.BrokerIssuance{AgentID: "reconciler", Scopes: []string{"invoices.read"}}})
	if !ok || name != "reconciler" || !slices.Equal(may, []string{"invoices.read"}) {
		t.Fatalf("broker certificate = %q %v %t", name, may, ok)
	}
	if _, _, ok := workloadCertificateName(store.Certificate{SANs: []string{"www.example.test"}}); ok {
		t.Fatal("a server certificate was taken for a workload's")
	}
}
