// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"testing"

	"trstctl.com/trstctl/internal/config"
)

// DP2-053: concurrent identical secret creates execute one command. Callers
// admitted after the burst replay the canonical result with the same key.
func TestServedIdenticalSecretCreatesCoalesceAndReplay(t *testing.T) {
	h := newServedHarness(t, config.Protocols{}, withSecretsEnabled(t, nil))
	registerServedTenant(t, h, "identical secret creates tenant")
	tok := seedScopedToken(t, h.store, h.tenant, "secrets:read", "secrets:write")

	const callers = 12
	statuses := make([]int, callers)
	bodies := make([]string, callers)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			st, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/secrets/store", tok, "secret-retry-storm",
				map[string]any{"name": "retry-storm", "value": "one-value"})
			statuses[i], bodies[i] = st, string(body)
		}(i)
	}
	close(start)
	wg.Wait()

	created := 0
	var retry []int
	for i, st := range statuses {
		switch st {
		case http.StatusCreated:
			created++
		case http.StatusConflict:
			if !strings.Contains(bodies[i], "still in progress") {
				t.Fatalf("caller %d: 409 that is not the documented in-progress answer: %s", i, bodies[i])
			}
			retry = append(retry, i)
		case http.StatusTooManyRequests:
			if !strings.Contains(bodies[i], "too many in-flight requests from this client") {
				t.Fatalf("caller %d: 429 that is not bounded client admission: %s", i, bodies[i])
			}
			retry = append(retry, i)
		default:
			t.Fatalf("caller %d: status %d (want 201, in-progress 409, or bounded 429): %s", i, st, bodies[i])
		}
	}
	if created == 0 {
		t.Fatalf("no caller received the canonical 201 (statuses=%v)", statuses)
	}
	for _, i := range retry {
		st, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/secrets/store", tok, "secret-retry-storm",
			map[string]any{"name": "retry-storm", "value": "one-value"})
		if st != http.StatusCreated {
			t.Fatalf("caller %d replay after admission cleared: %d %s", i, st, body)
		}
	}
	// Exactly one secret version exists: the command ran once.
	st, body := secretsReq(t, h, http.MethodGet, "/api/v1/secrets/store", tok, nil)
	if st != http.StatusOK {
		t.Fatalf("list secrets: %d %s", st, body)
	}
	var listed struct {
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal(body, &listed); err != nil {
		t.Fatal(err)
	}
	matches := 0
	for _, it := range listed.Items {
		if it["name"] == "retry-storm" {
			matches++
			if v, ok := it["version"].(float64); ok && v != 1 {
				t.Fatalf("secret version after the identical-retry storm = %v, want 1: %s", v, body)
			}
		}
	}
	if matches != 1 {
		t.Fatalf("secrets named retry-storm = %d, want exactly one: %s", matches, body)
	}
}
