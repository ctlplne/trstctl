// SPDX-License-Identifier: BUSL-1.1

package enrollmentdiag

import (
	"errors"
	"fmt"
	"net"
	"testing"
)

// C0450: a validation refusal whose cause is "could not read the challenge"
// is diagnosed as not visible, while a wrong value stays a wrong value.
func TestC0450ValidationCauseReachesTheDiagnosis(t *testing.T) {
	notVisible := []error{
		fmt.Errorf("lookup: %w", &net.DNSError{Err: "no such host", Name: "_acme-challenge.a.example", IsNotFound: true}),
		fmt.Errorf("%w: resolver refused", ErrChallengeNotVisible),
	}
	for _, err := range notVisible {
		if d := ClassifyACME(StepValidation, "unauthorized", err); d.Cause != CauseChallengeNotVisible {
			t.Fatalf("%v: cause = %q, want challenge_not_visible", err, d.Cause)
		}
	}
	for _, err := range []error{nil, errors.New("key authorization mismatch")} {
		if d := ClassifyACME(StepValidation, "unauthorized", err); d.Cause != CauseChallengeWrongValue {
			t.Fatalf("%v: cause = %q, want challenge_wrong_value", err, d.Cause)
		}
	}
	if d := ClassifyACME(StepAccount, "unauthorized", notVisible[0]); d.Cause != CauseEABUnauthorized {
		t.Fatalf("account step cause = %q, want eab_unauthorized", d.Cause)
	}
}
