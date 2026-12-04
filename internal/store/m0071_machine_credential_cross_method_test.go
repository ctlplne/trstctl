// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"sync"
	"testing"
	"time"
)

// M0071: a machine credential is single-use across every method that can
// verify it, including when two methods race for the first use.
func TestM0071MachineCredentialIsSingleUseAcrossMethods(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	const tenantID, otherTenant = "a0071000-0000-4000-8b01-000000000000", "a0071000-0000-4000-8b02-000000000000"
	seedTenant(t, s, tenantID)
	seedTenant(t, s, otherTenant)
	expires := time.Now().Add(time.Hour).UTC()
	if first, err := s.FirstMachineCredentialUse(ctx, tenantID, "jwt", "jti:shared", expires, 100); err != nil || !first {
		t.Fatalf("first use = %v %v", first, err)
	}
	for _, method := range []string{"oidc", "kubernetes", "jwt"} {
		if first, err := s.FirstMachineCredentialUse(ctx, tenantID, method, "jti:shared", expires, 100); err != nil || first {
			t.Fatalf("a used token through %s = %v %v; want a replay", method, first, err)
		}
	}
	// A multi-use exchange grant under one method is not a grant under another.
	if ok, err := s.UseMachineCredential(ctx, tenantID, "oidc", "jti:shared", expires, 100, 5); err != nil || ok {
		t.Fatalf("a used token as a multi-use exchange under another method = %v %v; want refused", ok, err)
	}
	if first, err := s.FirstMachineCredentialUse(ctx, otherTenant, "oidc", "jti:shared", expires, 100); err != nil || !first {
		t.Fatalf("another tenant = %v %v; want its own record", first, err)
	}
	methods := []string{"jwt", "oidc", "kubernetes", "gcp", "azure", "aws"}
	var wg sync.WaitGroup
	wins := make(chan string, len(methods))
	for _, method := range methods {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if first, err := s.FirstMachineCredentialUse(ctx, tenantID, method, "jti:raced", expires, 100); err != nil {
				t.Error(err)
			} else if first {
				wins <- method
			}
		}()
	}
	wg.Wait()
	if len(wins) != 1 {
		t.Fatalf("%d methods won the first use of one token; want 1", len(wins))
	}
}
