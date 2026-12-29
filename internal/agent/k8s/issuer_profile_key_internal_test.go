// SPDX-License-Identifier: BUSL-1.1

package k8s

import (
	"errors"
	"fmt"
	"testing"
	"time"
)

// The rule of an issuer is part of the idempotency key: the same request under another rule is
// another issuance, and must not be answered with the first one's certificate.
func TestIssuerProfileNameChangesTheIdempotencyKey(t *testing.T) {
	csr := []byte{1, 2, 3}
	a := signerIdempotencyKey("u", csr, time.Hour, nil, "rule-a")
	if a == signerIdempotencyKey("u", csr, time.Hour, nil, "rule-b") || a == signerIdempotencyKey("u", csr, time.Hour, nil, "") {
		t.Fatal("two rules share one idempotency key")
	}
	if a != signerIdempotencyKey("u", csr, time.Hour, nil, "rule-a") {
		t.Fatal("the key is not stable for one rule")
	}
}

// A refused token is repaired in the control plane or in a Secret at any moment, so a request that
// failed for it keeps being tried. A rule that refuses the names does not change by asking again.
func TestOnlyARuleRefusalStopsTheRetries(t *testing.T) {
	for status, final := range map[int]bool{401: false, 403: false, 408: false, 409: false, 429: false, 500: false, 503: false, 400: true, 404: true, 422: true} {
		err := permanentSignerRefusal(fmt.Errorf("sign: %w", &SignerStatusError{Status: status, Detail: "x"}))
		var stopped permanentError
		if got := errors.As(err, &stopped); got != final {
			t.Errorf("status %d: final = %v, want %v", status, got, final)
		}
	}
}
