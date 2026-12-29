// SPDX-License-Identifier: BUSL-1.1

package signing

import (
	"errors"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/crypto"
)

// A call that cannot reach the signer carries crypto.ErrSignerUnavailable, so
// handlers answer a retryable 503 naming the signer; its gRPC status is kept,
// and a refusal by a reachable signer is left as it was.
func TestUnreachableSignerCallsAreMarkedUnavailable(t *testing.T) {
	down := markSignerUnavailable(status.Error(codes.Unavailable, "connection refused"))
	if !errors.Is(down, crypto.ErrSignerUnavailable) || status.Code(down) != codes.Unavailable {
		t.Fatalf("unreachable signer = %v (code %v)", down, status.Code(down))
	}
	refused := status.Error(codes.PermissionDenied, "dual-control authorization token is invalid")
	if got := markSignerUnavailable(refused); errors.Is(got, crypto.ErrSignerUnavailable) || got != refused {
		t.Fatalf("a refusal became %v", got)
	}
	if markSignerUnavailable(nil) != nil {
		t.Fatal("a successful call gained an error")
	}
}
