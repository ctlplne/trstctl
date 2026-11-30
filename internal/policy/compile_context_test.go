// SPDX-License-Identifier: BUSL-1.1

package policy

import (
	"context"
	"errors"
	"testing"
)

func TestPolicyCompilationHonorsCanceledContext(t *testing.T) {
	live, err := NewLive(Config{})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, _, _, err = live.PrepareModuleContext(ctx, BaseModule)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("compilation returned %v, want context cancellation", err)
	}
}
