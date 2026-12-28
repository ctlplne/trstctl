// SPDX-License-Identifier: BUSL-1.1

package tenantturns_test

import (
	"context"
	"slices"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/tenantturns"
)

func TestOrganizationsTakeTurns(t *testing.T) {
	var order []string
	tenantturns.Run(t.Context(), []string{"a", "b", "c"}, map[string][]int{"a": {1, 2, 3}, "b": {1}, "c": {1, 2}}, 1, 0,
		func(_ context.Context, organization string, _ int) { order = append(order, organization) })
	if want := []string{"a", "b", "c", "a", "c", "a"}; !slices.Equal(order, want) {
		t.Fatalf("order = %v, want %v", order, want)
	}
}

// A slow organization takes one of the places and no more, and only for its share of a round.
func TestASlowOrganizationHoldsUpNoOther(t *testing.T) {
	release := make(chan struct{})
	others := make(chan string, 8)
	done := make(chan struct{})
	go func() {
		defer close(done)
		tenantturns.Run(t.Context(), []string{"slow", "b"}, map[string][]int{"slow": {1, 2, 3}, "b": {1, 2, 3}}, 2, time.Nanosecond,
			func(_ context.Context, organization string, _ int) {
				if organization == "slow" {
					<-release
					return
				}
				others <- organization
			})
	}()
	select {
	case <-others:
	case <-time.After(10 * time.Second):
		t.Fatal("another organization waited for the slow one")
	}
	close(release)
	<-done
}
