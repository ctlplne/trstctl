// SPDX-License-Identifier: BUSL-1.1

package enrollmentdiag

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/bulkhead"
	"trstctl.com/trstctl/internal/crypto"
)

// A renewal that does not carry the identity of the certificate that signs it
// is refused for that reason, and the row says what differs rather than
// sending the operator to template permissions.
func TestESTRenewalIdentityMismatchNamesWhatDiffers(t *testing.T) {
	err := fmt.Errorf("%w: the subject differs from the authenticated certificate (request CN=a, certificate CN=b)", crypto.ErrCSRNotBoundToIdentity)
	d := ClassifyEST(StepAuthorize, http.StatusForbidden, err)
	if !strings.Contains(d.Summary, "request CN=a, certificate CN=b") {
		t.Errorf("summary %q does not say what differs", d.Summary)
	}
	if strings.Contains(d.Remediation, "Enroll permission") || !d.Actionable() {
		t.Errorf("remediation %q still names template permissions or is empty", d.Remediation)
	}
}

// Every closed reason a protocol handler records is placed at a cause. An
// unplaced row sends the operator to the audit log for what the row should say.
func TestNoCMPReasonOfTheClosedSetFallsThroughToUnknown(t *testing.T) {
	for _, reason := range CMPReasons() {
		d := ClassifyCMP(StepUnknownStep, reason, nil)
		if d.Cause == CauseUnknown || !d.Actionable() {
			t.Errorf("CMP reason %q is not placed: %+v", reason, d)
		}
	}
}

// The failures every handler can meet are placed the same way by all three
// protocols, whichever step the handler names.
func TestSharedFailuresArePlacedByEveryProtocol(t *testing.T) {
	failures := map[string]struct {
		err  error
		want Cause
	}{
		"worker pool full":    {bulkhead.ErrRejected, CauseCapacityFull},
		"deadline":            {context.DeadlineExceeded, CauseTimedOut},
		"weak subject key":    {crypto.ErrWeakKey, CauseKeyRefused},
		"compromised key":     {crypto.ErrCompromisedKey, CauseKeyRefused},
		"identity not bound":  {fmt.Errorf("%w: the subject differs", crypto.ErrCSRNotBoundToIdentity), CauseNameNotPermitted},
		"signer is not there": {crypto.ErrSignerUnavailable, CauseSignerUnavailable},
	}
	for name, failure := range failures {
		for protocol, classify := range map[string]func(error) Diagnosis{
			"est":  func(err error) Diagnosis { return ClassifyEST(StepIssue, 0, err) },
			"scep": func(err error) Diagnosis { return ClassifySCEP(StepIssue, "badRequest", err) },
			"cmp":  func(err error) Diagnosis { return ClassifyCMP(StepIssue, CMPReasonUnknown, err) },
		} {
			if d := classify(failure.err); d.Cause != failure.want || !d.Actionable() {
				t.Errorf("%s over %s: %+v, want an actionable %s row", name, protocol, d, failure.want)
			}
		}
	}
}
