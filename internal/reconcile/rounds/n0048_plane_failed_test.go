// SPDX-License-Identifier: BUSL-1.1

package rounds_test

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/reconcile/rounds"
)

// N0048: one failing plane is recorded and does not stop the other planes, and
// the round cannot claim agreement while a plane is failing.
func TestN0048FailingPlaneIsRecordedAndOthersStillRun(t *testing.T) {
	log := &memoryLog{}
	root := bytes.Repeat([]byte{0x44}, 32)
	src := digestSource{
		// "self" has no fixture, so its observation fails.
		"vault": signedDigest(t, "tenant-a", "vault", "1", root),
		"kms":   signedDigest(t, "tenant-a", "kms", "1", root),
	}
	s := disagreementScheduler(t, src, &captureSink{}, log, "self", "vault", "kms")
	result, fired, err := s.RunDue(context.Background())
	if !fired || err == nil {
		t.Fatalf("fired=%v err=%v, want the round to report the plane failure", fired, err)
	}
	if got := src.calls(); !equalStrings(got, []string{"self", "vault", "kms"}) {
		t.Fatalf("digest calls = %v, want every plane observed", got)
	}
	if len(result.Digests) != 2 || result.Agreed {
		t.Fatalf("digests=%d agreed=%v, want 2 digests and no agreement", len(result.Digests), result.Agreed)
	}
	for _, ev := range log.events {
		if ev.Type == rounds.EventTypeRoundAgreement {
			t.Fatal("round with a failed plane recorded agreement")
		}
	}
	ev := findEvent(t, log.events, rounds.EventTypeRoundPlaneFailed)
	if strings.Contains(string(ev.Data), "fixture") {
		t.Fatalf("plane failure event carries error text: %s", ev.Data)
	}
	var got rounds.PlaneFailure
	if err := json.Unmarshal(ev.Data, &got); err != nil {
		t.Fatal(err)
	}
	if got.AuthorityID != "self" || got.Stage != rounds.PlaneStageObserve || got.TenantID != "tenant-a" || got.RoundID == "" {
		t.Fatalf("plane failure = %+v", got)
	}
}
