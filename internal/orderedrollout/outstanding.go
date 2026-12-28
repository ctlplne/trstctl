// SPDX-License-Identifier: BUSL-1.1

package orderedrollout

import (
	"encoding/json"
	"maps"
	"slices"
	"time"
)

// Outstanding is a job of a run that was queued and has no answer yet. Whoever
// watches the queue looks for it under Key.
type Outstanding struct {
	DestinationID string
	Phase         Phase
	Generation    int
	SentAt        time.Time
	Key           string
	// KeyHome says that this is the renewal job of the key home, which ends with a
	// certificate and an installation and not with an answer.
	KeyHome bool
}

// Outstanding lists the queued jobs of an open run.
func (r Run) Outstanding(p Plan) []Outstanding {
	if r.Step.Over() {
		return nil
	}
	var renewal struct {
		Key string `json:"key"`
	}
	_ = json.Unmarshal(r.Renewal, &renewal)
	var out []Outstanding
	for _, name := range slices.Sorted(maps.Keys(r.Jobs)) {
		j := r.Jobs[name]
		if j.State != JobSent {
			continue
		}
		o := Outstanding{DestinationID: j.DestinationID, Phase: j.Phase, Generation: j.Generation, SentAt: j.SentAt}
		kind := WorkStep
		switch {
		case j.Phase == phaseKey, j.Phase == PhaseSwitch && j.DestinationID == p.KeyHome:
			o.KeyHome, o.Key = true, renewal.Key
		case j.Phase == phaseOffer:
			kind = WorkOffer
		case j.Phase == phaseObserve:
			kind = WorkObserve
		}
		if !o.KeyHome {
			o.Key = Work{Kind: kind, DestinationID: j.DestinationID, Phase: j.Phase, Generation: j.Generation}.Key(r.ID)
		}
		out = append(out, o)
	}
	return out
}
