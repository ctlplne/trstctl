// SPDX-License-Identifier: BUSL-1.1

package orchestrator_test

import (
	"fmt"
	"testing"

	"trstctl.com/trstctl/internal/enrollmentdiag"
	"trstctl.com/trstctl/internal/orchestrator"
)

// The host name in a request is the sender's own text. Refusals that differ only in that name
// are one row, so nobody can make rows by inventing names.
func TestEnrollmentRefusalsThatDifferOnlyInTheHostNameShareOneRow(t *testing.T) {
	s, log, _ := recordingSpine(t)
	o := orchestrator.NewOrchestrator(log, s, nil)
	for i := range 5 {
		diagnosis := enrollmentdiag.Diagnose(enrollmentdiag.ProtocolSCEP, enrollmentdiag.StepOrder, enrollmentdiag.CauseRequestMalformed).
			WithEvidence(enrollmentdiag.Evidence{OperationRef: "scep:challenge", EndpointRef: fmt.Sprintf("invented-%d.example.test", i)})
		if err := o.RecordEnrollmentDiagnosis(t.Context(), tenantA, diagnosis); err != nil {
			t.Fatal(err)
		}
	}
	rows, err := s.ListEnrollmentDiagnostics(t.Context(), tenantA, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("%d rows, want one", len(rows))
	}
}
