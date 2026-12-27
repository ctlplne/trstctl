// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/crypto"
)

// Two clusters of one organization, both set up with the issuer that kubeadm, k3s, RKE2 and
// kind write by themselves. Each has its own signing key and its own trust source. An agent ID
// belongs to the account of the cluster that proved it, whether a person registered it or it
// was taken on first use; the account of the same name in the other cluster does not get it.
func TestAgentIDStaysWithTheClusterThatProvedIt(t *testing.T) {
	const issuer = "https://kubernetes.default.svc.cluster.local"
	l := newAgentLab(t)
	second, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(second.Destroy)
	sources := map[string]string{}
	for name, key := range map[string]*crypto.LockedSigner{"cluster-one": l.authority, "cluster-two": second} {
		jwk, err := crypto.PublicJWK(key.Public(), "served-clock-key")
		if err != nil {
			t.Fatal(err)
		}
		var created struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(l.call(http.MethodPost, "/api/v1/workloads/attester-trust-sources", l.owner, map[string]any{
			"name": name, "method": "k8s_sat", "issuer": issuer, "audience": "trstctl", "jwks": crypto.JWKS{Keys: []crypto.JWK{jwk}},
		}, http.StatusCreated), &created); err != nil || created.ID == "" {
			t.Fatalf("trust source %s: %v", name, err)
		}
		sources[name] = created.ID
	}
	one := *l
	one.issuer = issuer
	two := one
	two.authority = second
	refusedInClusterTwo := func(agentID string) {
		t.Helper()
		status, raw := two.issue(l.stranger, two.request(agentID, "researcher"))
		if status != http.StatusForbidden || !strings.Contains(string(raw), "belongs to another workload") {
			t.Errorf("the account qa/researcher of the second cluster got agent ID %q of the first: HTTP %d %s", agentID, status, raw)
		}
	}
	bound := func(agentID string) string {
		t.Helper()
		var list struct {
			Items []struct {
				AgentID     string `json:"agent_id"`
				TrustSource string `json:"trust_source"`
			} `json:"items"`
		}
		if err := json.Unmarshal(l.call(http.MethodGet, "/api/v1/broker/agents", l.admin, nil, http.StatusOK), &list); err != nil {
			t.Fatal(err)
		}
		for _, item := range list.Items {
			if item.AgentID == agentID {
				return item.TrustSource
			}
		}
		return ""
	}
	registration := map[string]any{"method": "k8s_sat", "subject": "ns/qa/sa/researcher", "issuer": issuer, "scopes": []string{"tool:invoices.read"}}

	// The issuer text does not say which cluster is meant, so the person has to.
	l.call(http.MethodPut, "/api/v1/broker/agents/researcher", l.admin, registration, http.StatusUnprocessableEntity)
	registration["trust_source"] = sources["cluster-one"]
	l.call(http.MethodPut, "/api/v1/broker/agents/researcher", l.admin, registration, http.StatusOK)
	if got := bound("researcher"); got != sources["cluster-one"] {
		t.Errorf("the registered ID is bound to %q, want cluster-one", got)
	}
	refusedInClusterTwo("researcher")
	one.mustIssue("researcher", "researcher")

	one.mustIssue("unregistered", "researcher")
	if got := bound("unregistered"); got != sources["cluster-one"] {
		t.Errorf("the ID of a first use is bound to %q, want cluster-one", got)
	}
	refusedInClusterTwo("unregistered")
	one.mustIssue("unregistered", "researcher")

	// A change that does not name the source keeps it.
	delete(registration, "trust_source")
	registration["scopes"] = []string{"tool:invoices.read", "tool:invoices.write"}
	l.call(http.MethodPut, "/api/v1/broker/agents/researcher", l.admin, registration, http.StatusOK)
	if got := bound("researcher"); got != sources["cluster-one"] {
		t.Errorf("after a change of scopes the ID is bound to %q, want cluster-one", got)
	}
}
