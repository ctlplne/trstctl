// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"testing"

	"trstctl.com/trstctl/internal/config"
)

// Two proposals made when no rule exists both need that condition to hold.
// Approving the second must invalidate the first, even across replicas.
func TestFirstProfileProposalStopsAtFirstActivation(t *testing.T) {
	h := newServedHarness(t, config.Protocols{})
	registerServedTenant(t, h, "initial profile review tenant")
	writer := seedScopedTokenSubject(t, h.store, h.tenant, "writer", "profiles:read", "profiles:write")
	reviewer := seedScopedTokenSubject(t, h.store, h.tenant, "reviewer", "profiles:read", "profiles:write")
	const path = "/api/v1/profiles"
	const name = "initial-rule"
	propose := func(ttl string) string {
		t.Helper()
		status, body := secretsReqKey(t, h, http.MethodPost, path, writer, "proposal-"+ttl, map[string]any{
			"name": name, "spec": map[string]any{"max_validity": ttl, "requires_approval": true},
		})
		var out struct {
			ID string `json:"approval_id"`
		}
		if status != http.StatusAccepted || json.Unmarshal(body, &out) != nil || out.ID == "" {
			t.Fatalf("initial proposal: %d %s", status, body)
		}
		return path + "/approvals/" + out.ID
	}
	first, second := propose("72h"), propose("24h")
	approve := func(route, key string, want int) {
		t.Helper()
		status, body := secretsReqKey(t, h, http.MethodPost, route+"/approvals", reviewer, key, map[string]any{"reason": "reviewed first proposal"})
		if status != want {
			t.Errorf("approve %s: %d %s, want %d", key, status, body, want)
		}
	}
	approve(second, "newer", http.StatusOK)
	approve(second, "newer-replay", http.StatusOK)
	status, body := secretsReq(t, h, http.MethodGet, first, reviewer, nil)
	var stale struct{ State string }
	if status != http.StatusOK || json.Unmarshal(body, &stale) != nil || stale.State != "superseded" {
		t.Errorf("older first proposal remains actionable: %d %s", status, body)
	}
	approve(first, "late", http.StatusConflict)
	active, err := h.store.GetActiveProfile(t.Context(), h.tenant, name)
	if err != nil || active.Version != 1 {
		t.Fatalf("stale first proposal changed active rule: version %d, %v", active.Version, err)
	}
}

func TestConcurrentFirstProfileSavesActivateOnce(t *testing.T) {
	h := newServedHarness(t, config.Protocols{})
	registerServedTenant(t, h, "simultaneous first rule")
	writer := seedScopedTokenSubject(t, h.store, h.tenant, "writer", "profiles:read", "profiles:write")
	const count = 4
	var statuses [count]int
	var bodies [count][]byte
	var wg sync.WaitGroup
	ready := make(chan struct{})
	for i := range count {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-ready
			statuses[i], bodies[i] = secretsReqKey(t, h, http.MethodPost, "/api/v1/profiles", writer, fmt.Sprintf("save-%d", i), map[string]any{
				"name": "simultaneous", "spec": map[string]any{"max_validity": fmt.Sprintf("%dh", i+1)},
			})
		}()
	}
	close(ready)
	wg.Wait()
	created := 0
	for i, status := range statuses {
		switch status {
		case http.StatusCreated:
			created++
		case http.StatusAccepted:
			var proposal struct {
				ID string `json:"approval_id"`
			}
			if json.Unmarshal(bodies[i], &proposal) != nil || proposal.ID == "" {
				t.Fatal("missing review request")
			}
			parked, err := h.store.GetProfileEditApproval(t.Context(), h.tenant, proposal.ID)
			if err != nil || parked.ExpectedActiveVersion != 1 || parked.State != "awaiting_approval" {
				t.Errorf("queued save should wait on v1, got base %d state %s: %v", parked.ExpectedActiveVersion, parked.State, err)
			}
		default:
			t.Errorf("save %d: %d %s", i, status, bodies[i])
		}
	}
	v, err := h.store.GetActiveProfile(t.Context(), h.tenant, "simultaneous")
	if created != 1 || err != nil || v.Version != 1 {
		t.Fatalf("want exactly one initial version, got statuses %v active v%d: %v", statuses, v.Version, err)
	}
}
