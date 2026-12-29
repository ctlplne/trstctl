// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"strings"
	"testing"
)

// A certificate request sent with a selected certificate means the requester holds
// the key; the refusal says what to do, not only which field to change.
func TestSelectedCertificateWithARequestPointsToANewRequest(t *testing.T) {
	err := validateTransitionRequest(transitionRequest{To: "issued", SelectedCertificateID: "0a6cbd4e-54a5-4c07-9a3c-0b8a1d1a7f10", SubjectCSRPEM: "csr"})
	if err == nil || !strings.Contains(err.Error(), "trstctl-cli issuance-requests open -f request.json") || strings.Contains(err.Error(), "set to to renewing") {
		t.Fatalf("with a request: %v", err)
	}
	err = validateTransitionRequest(transitionRequest{To: "issued", SelectedCertificateID: "0a6cbd4e-54a5-4c07-9a3c-0b8a1d1a7f10"})
	if err == nil || !strings.Contains(err.Error(), `set "to" to "renewing"`) || strings.Contains(err.Error(), "issuance-requests") {
		t.Fatalf("without a request: %v", err)
	}
}
