// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/authz"
)

// TestC0342PQCClosureRecordsTheAuthenticatedSubject proves the signed closure
// names the caller who closed it, never the string the request supplied.
func TestC0342PQCClosureRecordsTheAuthenticatedSubject(t *testing.T) {
	ctx := context.WithValue(context.Background(), principalCtxKey, authz.Principal{TenantID: "t", Subject: "alice@example.test"})
	by, behalf, err := pqcClosureActors(ctx, "the CISO")
	if err != nil || by != "alice@example.test" || behalf != "the CISO" {
		t.Fatalf("closer = %q on behalf of %q (%v)", by, behalf, err)
	}
	if by, behalf, _ = pqcClosureActors(ctx, ""); by != "alice@example.test" || behalf != "" {
		t.Fatalf("no label: %q %q", by, behalf)
	}
	if _, _, err := pqcClosureActors(ctx, strings.Repeat("x", maxPQCClosureLabel+1)); err == nil {
		t.Fatal("an oversized label was accepted")
	}
	if _, _, err := pqcClosureActors(context.Background(), "alice"); err == nil {
		t.Fatal("a closure without an authenticated subject was accepted")
	}
}
