// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"testing"

	"trstctl.com/trstctl/internal/store"
)

// A binding made before trust sources were kept names none, and admits the workload once
// more; a binding that names one admits no other.
func TestAgentBindingHoldsItsTrustSource(t *testing.T) {
	a := store.BrokerAgent{State: store.BrokerAgentActive, Method: "k8s_sat", Subject: "ns/qa/sa/a", Issuer: "https://k8s"}
	if !a.Admits("k8s_sat", "ns/qa/sa/a", "https://k8s", "source-two") {
		t.Fatal("a binding from before refused the next proof")
	}
	a.TrustSource = "source-one"
	if a.Admits("k8s_sat", "ns/qa/sa/a", "https://k8s", "source-two") || a.Admits("k8s_sat", "ns/qa/sa/a", "https://k8s", "") {
		t.Fatal("another platform with the same issuer text is admitted")
	}
	if !a.OwnsIssuance(&store.BrokerIssuance{Method: "k8s_sat", Subject: "ns/qa/sa/a"}) ||
		a.OwnsIssuance(&store.BrokerIssuance{Method: "k8s_sat", Subject: "ns/qa/sa/a", TrustSource: "source-two"}) {
		t.Fatal("certificates are claimed by the wrong binding")
	}
}
