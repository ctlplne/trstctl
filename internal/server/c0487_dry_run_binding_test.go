// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"strings"
	"testing"
)

// C0487: the dry-run receipt follows the queued job, not the agent's claim.
func TestC0487DryRunPlanBoundToQueuedJob(t *testing.T) {
	payload := []byte(`{"connector":"nginx","target":"edge-1"}`)
	good := `{"connector":"nginx","target":"edge-1","ready":true,"steps":[{"name":"a","status":"ok"}]}`
	if out, ok := dryRunPlanForJob(payload, good); !ok || !strings.Contains(out, `"edge-1"`) {
		t.Fatalf("matching plan refused: %v %q", ok, out)
	}
	for name, plan := range map[string]string{
		"other target":    `{"connector":"nginx","target":"edge-2","ready":true}`,
		"other connector": `{"connector":"apache","target":"edge-1","ready":true}`,
		"unknown field":   `{"connector":"nginx","target":"edge-1","ready":true,"extra":1}`,
		"not json":        `ready`,
	} {
		if _, ok := dryRunPlanForJob(payload, plan); ok {
			t.Fatalf("%s: plan accepted", name)
		}
	}
	long := strings.Repeat("x", 5000)
	out, ok := dryRunPlanForJob(payload, `{"connector":"nginx","target":"edge-1","ready":true,"would_mutate":["`+long+`"]}`)
	if !ok || len(out) > 1500 {
		t.Fatalf("long text not bounded: ok=%v len=%d", ok, len(out))
	}
	if _, ok := dryRunPlanForJob([]byte(`{}`), good); ok {
		t.Fatal("job without connector/target accepted a plan")
	}
}
