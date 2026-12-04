// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// N0215: one tenant failing its retention command does not stop the tenants
// after it.
func TestN0215RetentionContinuesPastAFailingTenant(t *testing.T) {
	w := &PrivacyRetentionWorker{}
	var seen []string
	sum, err := w.runTenants(context.Background(), []string{"t1", "t2", "t3"}, func(_ context.Context, id string) (map[string]int, error) {
		seen = append(seen, id)
		if id == "t2" {
			return nil, errors.New("cannot get array length of a scalar")
		}
		return map[string]int{"owners": 1}, nil
	})
	if len(seen) != 3 || sum.TenantsProcessed != 2 || sum.RowsAnonymized != 2 {
		t.Fatalf("seen=%v summary=%+v", seen, sum)
	}
	if err == nil || !strings.Contains(err.Error(), "tenant t2") {
		t.Fatalf("the failing tenant was not reported: %v", err)
	}
}
