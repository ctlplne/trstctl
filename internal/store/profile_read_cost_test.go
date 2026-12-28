// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"slices"
	"testing"

	"trstctl.com/trstctl/internal/store"
)

// An issuance reads the active certificate rules more than once. Each read is one message:
// the transaction, the statement and the commit travel together.
func TestActiveRulesAreReadInOneRoundTrip(t *testing.T) {
	newStore(t) // an empty database
	tracer := &setupTracer{}
	s, err := store.Open(t.Context(), testDSN, store.WithQueryTracer(tracer))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for range 2 { // the second time the statement is prepared
		tracer.take()
		if _, err := s.EnrollmentProfileCandidates(t.Context(), tenantA); err != nil {
			t.Fatal(err)
		}
		if _, err := s.ListProfiles(t.Context(), tenantA); err != nil {
			t.Fatal(err)
		}
		if sent := tracer.take(); !slices.Equal(sent, []string{"[batch]", "[batch]"}) {
			t.Fatalf("two reads of the rules sent %q", sent)
		}
	}
}
