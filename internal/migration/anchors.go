// SPDX-License-Identifier: BUSL-1.1

package migration

// Taking an old anchor off the hosts. After a compromise response moved every service, a
// trust file that an earlier run wrote for the compromised CA is removed on a person's
// command, by the same host job that a rollback uses, which removes a file only while it
// holds exactly that certificate.

import (
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"
)

// AnchorRemovalWave names the work of anchor removals; no cohort has this ID.
const AnchorRemovalWave = "anchor"

// ActionRemoveOldAnchor removes a trust file of the compromised CA from one host.
const ActionRemoveOldAnchor ActionKind = "remove_old_anchor"

// AnchorRemoval is one trust file that the run removes, and what the host answered.
type AnchorRemoval struct {
	AgentID     string     `json:"agent_id"`
	Path        string     `json:"path"`
	Fingerprint string     `json:"fingerprint"`
	AnchorPEM   []byte     `json:"anchor_pem"`
	Verdict     Verdict    `json:"verdict,omitempty"`
	Cause       string     `json:"cause,omitempty"`
	At          *time.Time `json:"at,omitempty"`
}

// Led reports whether a person leads the run: a compromise response that holds, takes back
// and revokes on command. Such a run has records and work of its own, which a release that
// does not know these steps neither reads nor claims.
func Led(run Run) bool { return run.Incident != nil && run.Incident.RevocationOnCommand }

// StartAnchorRemoval queues the removal of the given trust files.
func StartAnchorRemoval(in Run, removals []AnchorRemoval) (Run, []Action, error) {
	if !Led(in) || in.Status != RunComplete {
		return in, nil, errors.New("migration: anchors come off after every service serves its new certificate")
	}
	if len(removals) == 0 {
		return in, nil, errors.New("migration: no trust file that trstctl wrote can be removed now")
	}
	out := cloneRun(in)
	for _, removal := range removals {
		if strings.TrimSpace(removal.AgentID) == "" || removal.Path == "" || removal.Fingerprint == "" || len(removal.AnchorPEM) == 0 {
			return in, nil, errors.New("migration: an anchor removal names its host, file and certificate")
		}
		if slices.ContainsFunc(out.AnchorRemovals, func(have AnchorRemoval) bool {
			return have.AgentID == removal.AgentID && have.Path == removal.Path && have.Verdict == ""
		}) {
			continue
		}
		removal.Verdict, removal.Cause, removal.At = "", "", nil
		out.AnchorRemovals = append(out.AnchorRemovals, removal)
	}
	return out, pendingAnchorRemovals(out), nil
}

func pendingAnchorRemovals(run Run) []Action {
	var out []Action
	for i, removal := range run.AnchorRemovals {
		if removal.Verdict == "" {
			out = append(out, Action{Kind: ActionRemoveOldAnchor, WaveID: AnchorRemovalWave, IdentityID: strconv.Itoa(i)})
		}
	}
	return out
}

// AnchorRemovalAt returns the removal that an action or a receipt names.
func AnchorRemovalAt(run Run, id string) (AnchorRemoval, bool) {
	i, err := strconv.Atoi(id)
	if err != nil || i < 0 || i >= len(run.AnchorRemovals) {
		return AnchorRemoval{}, false
	}
	return run.AnchorRemovals[i], true
}

// ObserveAnchorRemoval records what the host answered for one removal.
func ObserveAnchorRemoval(in Run, id string, verdict Verdict, cause string, at time.Time) (Run, []Action, error) {
	current, found := AnchorRemovalAt(in, id)
	switch {
	case !found:
		return in, nil, errors.New("migration: the receipt names no anchor removal of this run")
	case current.Verdict == verdict:
		return cloneRun(in), nil, nil
	case current.Verdict != "":
		return in, nil, errors.New("migration: observation conflicts with the retained signed verdict")
	}
	out := cloneRun(in)
	i, _ := strconv.Atoi(id)
	stamp := at.UTC()
	out.AnchorRemovals[i].Verdict, out.AnchorRemovals[i].Cause, out.AnchorRemovals[i].At = verdict, cause, &stamp
	return out, nil, nil
}
