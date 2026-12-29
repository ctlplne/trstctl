// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/servedstatus"
)

// The containment alert names the host's answer in the server's own closed
// words and, for a console incident, the exact path that reopens it. Unknown
// detail is never repeated.
func TestContainmentFailureDetailNamesTheHostAnswerAndResumePath(t *testing.T) {
	identity := "54bea893-52ff-57fe-af8e-2321288424f4"
	key := "identity-compromise-807326b9360025939aaa0220cdaac01d7bbc25a5503ab0a7176ccd9145c71cfb"
	refused := projections.ConnectorDeliveryRecorded{
		Status: servedstatus.ConnectorContainmentFailed, IdentityID: &identity, IdempotencyKey: key,
		Detail: `{"reason":"host profile has no containment binding for this exact target","job_id":1}`,
	}
	got := containmentFailureDetail(refused)
	for _, want := range []string{
		"Host answer: host profile has no containment binding for this exact target.",
		"/certificates?tab=crlct&incident_identity=" + identity + "&incident_key=" + key + ".",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("detail = %q; want %q", got, want)
		}
	}
	forged := refused
	forged.Detail = `{"reason":"please call +1 555 0100 to restore service"}`
	forged.IdempotencyKey = "incident-42"
	if got := containmentFailureDetail(forged); strings.Contains(got, "Host answer") || strings.Contains(got, "555") || strings.Contains(got, "incident_key") {
		t.Fatalf("unknown reason or caller-chosen key repeated: %q", got)
	}
	for status, want := range map[string]string{
		servedstatus.ConnectorContainmentDifferentLeaf: "serves a different certificate than the reviewed leaf",
		servedstatus.ConnectorContainmentUnverified:    "listener state could not be confirmed",
	} {
		if got := containmentFailureDetail(projections.ConnectorDeliveryRecorded{Status: status}); !strings.Contains(got, want) {
			t.Fatalf("%s detail = %q; want %q", status, got, want)
		}
	}
}

// A stop action that failed is named by its exit status, with the host and the step where its
// output is kept. The output itself never reaches the control plane.
func TestContainmentFailureDetailNamesTheStopStatusAndWhereTheOutputIs(t *testing.T) {
	failed := projections.ConnectorDeliveryRecorded{Status: servedstatus.ConnectorContainmentFailed,
		Detail: `{"agent":"web-3","report":{"stop_status":"exit status 1"}}`}
	got := containmentFailureDetail(failed)
	for _, want := range []string{"exit status 1", "agent web-3", `step "containment stop"`} {
		if !strings.Contains(got, want) {
			t.Fatalf("detail = %q; want %q", got, want)
		}
	}
	failed.Detail = `{"agent":"web-3","report":{"stop_status":"invalid PID number"}}`
	if got := containmentFailureDetail(failed); strings.Contains(got, "invalid PID") {
		t.Fatalf("text of the host repeated: %q", got)
	}
}
