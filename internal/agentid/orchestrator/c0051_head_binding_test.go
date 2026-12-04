// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"slices"
	"testing"

	"trstctl.com/trstctl/internal/agentid/delegation"
)

func staged(agent string, values ...string) stagedIssuance {
	var s stagedIssuance
	s.AgentID = agent
	s.ResourceValues = values
	return s
}

func headChain(delegate string, values ...string) delegation.PreconditionsBody {
	var resources []delegation.ResourceSelector
	for _, v := range values {
		resources = append(resources, delegation.ResourceSelector{Kind: "service", Value: v})
	}
	return delegation.PreconditionsBody{Chain: []delegation.RecordEnvelope{
		{Record: delegation.Record{TenantID: "t", DelegatorID: "root", DelegateID: "middle"}},
		{Record: delegation.Record{TenantID: "t", DelegatorID: "middle", DelegateID: delegate,
			Authority: delegation.Authority{Resources: resources}}},
	}}
}

// TestC0051RequestIsBoundToTheChainHeadDelegate proves a chain-bound request naming any
// agent other than the verified head's delegate is refused before a verdict or key
// operation, so a stored chain cannot be replayed for another identity.
func TestC0051RequestIsBoundToTheChainHeadDelegate(t *testing.T) {
	s := staged("someone-else")
	if err := bindRequestToChainHead(&s, headChain("leaf", "svc-a")); err == nil {
		t.Fatal("a request for an agent that is not the chain head's delegate was accepted")
	}
	ok := staged("leaf")
	if err := bindRequestToChainHead(&ok, headChain("leaf", "svc-a")); err != nil {
		t.Fatalf("the head's own delegate was refused: %v", err)
	}
	// An attestation-only request has no head to bind to.
	none := staged("anything")
	if err := bindRequestToChainHead(&none, delegation.PreconditionsBody{}); err != nil {
		t.Fatalf("chainless request refused: %v", err)
	}
}

// TestC0053ReachabilityStartsFromTheHeadAuthority proves the reachability start set is the
// head authority's own resource selectors: free request values that differ are refused, an
// empty request takes the head's, and a request cannot narrow the set to evade the ceiling.
func TestC0053ReachabilityStartsFromTheHeadAuthority(t *testing.T) {
	s := staged("leaf", "harmless")
	if err := bindRequestToChainHead(&s, headChain("leaf", "payments-db", "vault")); err == nil {
		t.Fatal("resource_values that differ from the head authority were accepted")
	}
	same := staged("leaf", "vault", "payments-db")
	if err := bindRequestToChainHead(&same, headChain("leaf", "payments-db", "vault")); err != nil {
		t.Fatal(err)
	}
	empty := staged("leaf")
	if err := bindRequestToChainHead(&empty, headChain("leaf", "payments-db", "vault")); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(empty.ResourceValues, []string{"payments-db", "vault"}) {
		t.Fatalf("start values = %v, want the head authority's", empty.ResourceValues)
	}
}

// TestC0053EmptyHeadAuthorityFailsClosed proves a chain head whose authority names no
// resource selectors is refused instead of producing a vacuous reachability verdict.
func TestC0053EmptyHeadAuthorityFailsClosed(t *testing.T) {
	s := staged("leaf")
	if err := bindRequestToChainHead(&s, headChain("leaf")); err == nil {
		t.Fatal("a chain head with an empty resource authority was accepted")
	}
	given := staged("leaf", "anything")
	if err := bindRequestToChainHead(&given, headChain("leaf")); err == nil {
		t.Fatal("request resources against an empty head authority were accepted")
	}
}
