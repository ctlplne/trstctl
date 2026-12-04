// SPDX-License-Identifier: BUSL-1.1

package rounds_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/reconcile/rounds"
)

// N0051: a disagreement whose witness could not be produced is itself written
// to the ledger, naming the pair and the failed step and nothing an observed
// plane chose.
func TestN0051UnwitnessedDisagreementIsRecorded(t *testing.T) {
	log := &memoryLog{}
	src := digestSource{
		"vault": signedDigest(t, "tenant-a", "vault", "1", bytes.Repeat([]byte{0x44}, 32)),
		"kms":   signedDigest(t, "tenant-a", "kms", "1", bytes.Repeat([]byte{0x55}, 32)),
	}
	cause := errors.New("refused: app/token=planted-by-observed-plane")
	sink := &captureSink{failWith: &rounds.WitnessStageError{Stage: rounds.WitnessStageSign, Err: cause}}
	s := disagreementScheduler(t, src, sink, log, "vault", "kms")
	if _, _, err := s.RunDue(context.Background()); !errors.Is(err, cause) {
		t.Fatalf("RunDue error = %v, want the sink's error", err)
	}
	ev := findEvent(t, log.events, rounds.EventTypeRoundWitnessFailed)
	if strings.Contains(string(ev.Data), "planted") {
		t.Fatalf("failure event carries the sink's error text: %s", ev.Data)
	}
	var got rounds.WitnessFailure
	if err := json.Unmarshal(ev.Data, &got); err != nil {
		t.Fatal(err)
	}
	if got.TenantID != "tenant-a" || got.LeftAuthorityID != "vault" || got.RightAuthorityID != "kms" ||
		got.Stage != rounds.WitnessStageSign || got.RoundID == "" {
		t.Fatalf("failure event = %+v, want the vault/kms pair at the sign step", got)
	}
}

// A sink that witnesses the disagreement leaves no failure event.
func TestN0051WitnessedDisagreementRecordsNoFailure(t *testing.T) {
	log := &memoryLog{}
	src := digestSource{
		"vault": signedDigest(t, "tenant-a", "vault", "1", bytes.Repeat([]byte{0x44}, 32)),
		"kms":   signedDigest(t, "tenant-a", "kms", "1", bytes.Repeat([]byte{0x55}, 32)),
	}
	s := disagreementScheduler(t, src, &captureSink{}, log, "vault", "kms")
	if _, _, err := s.RunDue(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, ev := range log.events {
		if ev.Type == rounds.EventTypeRoundWitnessFailed {
			t.Fatal("a witnessed disagreement recorded a witness failure")
		}
	}
}
