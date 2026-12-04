// SPDX-License-Identifier: BUSL-1.1

package validity

import (
	"context"
	"testing"
)

// M0062: a check reads the finding's file through the reader its context
// carries, so the run can share one read of it.
func TestM0062CheckReadsThroughContextReader(t *testing.T) {
	reads := 0
	ctx := WithFileReader(context.Background(), func(root, file string) ([]byte, error) {
		reads++
		return []byte("a\nAKIAABCDEFGHIJKLMNOP and no secret here\nc\n"), nil
	})
	for i := 0; i < 3; i++ {
		res := New(Config{}).CheckAWSFinding(ctx, "/nonexistent-root", "app.env", 2)
		if res.State != StateUnchecked || res.Detail != "no secret access key beside the access key ID" {
			t.Fatalf("result = %+v, want the line read through the reader", res)
		}
	}
	if reads != 3 {
		t.Fatalf("reader calls = %d, want one per check", reads)
	}
}
