// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package relay_test

import (
	"testing"

	"trstctl.com/trstctl/internal/orderedrollout"
)

// A server does nothing for a step that does not name it, as when a person left
// it out of the run.
func TestAServerRefusesAStepThatDoesNotNameIt(t *testing.T) {
	ca := newRolloutCA(t)
	web := newSite(t, ca, "web1", "target-web1", nil)
	ref := orderedrollout.JobRef{RolloutID: "ro", RunID: "run", DestinationID: web.targetID, Phase: orderedrollout.PhaseCheck, Generation: 1}
	for _, units := range [][]string{{}, {"another-unit"}} {
		got := web.answer(orderedrollout.JobStep, orderedrollout.StepPayload{Ref: ref, Target: web.target(),
			Request: orderedrollout.Request{Phase: orderedrollout.PhaseCheck, Old: &web.old, Units: units}})
		if got.Answer == nil || len(got.Answer.Units) != 1 || got.Answer.Units[0].State != orderedrollout.UnitRefused {
			t.Fatalf("units %v: %+v", units, got)
		}
	}
}
