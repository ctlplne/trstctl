// SPDX-License-Identifier: BUSL-1.1

package orchestrator_test

import (
	"context"
	"testing"

	"trstctl.com/trstctl/internal/orchestrator"
)

// An identical request that is refused releases the key of a command that already runs. The
// command that took effect still answers, and a retry replays its result instead of running it again.
func TestCommandThatTookEffectKeepsItsResultWhenAnIdenticalRequestReleasedTheKey(t *testing.T) {
	s := newStore(t)
	idem := orchestrator.NewIdempotency(s)
	ctx := context.Background()
	const (
		tenantID = "11111111-1111-1111-1111-111111111111"
		key      = "released-by-a-refused-twin"
		binding  = "sha256:one-command"
	)
	runs := 0
	out, err := idem.DoBound(ctx, tenantID, key, binding, func(context.Context) ([]byte, error) {
		runs++
		// The refused twin deletes the pending row while this command runs.
		if _, err := s.SystemPool().Exec(ctx, `DELETE FROM idempotency_keys WHERE tenant_id = $1 AND key = $2`, tenantID, key); err != nil {
			t.Fatal(err)
		}
		return []byte("done"), nil
	})
	if err != nil || string(out) != "done" {
		t.Fatalf("result %q, error %v; want the result of the command that took effect", out, err)
	}
	out, err = idem.DoBound(ctx, tenantID, key, binding, func(context.Context) ([]byte, error) {
		runs++
		return []byte("again"), nil
	})
	if err != nil || string(out) != "done" || runs != 1 {
		t.Fatalf("retry: result %q, error %v, runs %d; want a replay of the first result", out, err, runs)
	}
}
