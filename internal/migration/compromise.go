// SPDX-License-Identifier: BUSL-1.1

package migration

// A compromise response that a person leads. The run moves one cohort at a time through
// the same gates as any migration. It holds before a cohort that asks for a confirmation,
// puts chosen members back on their previous certificate while the rest stays, moves them
// again later, and revokes the replaced certificates only when the person says so.

import (
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"
)

// advance starts what follows a finished cohort: the next one, unless it waits for a
// person; then the revocation of the next cohort, when that was asked for. Members that
// were taken back are moved again only on a person's word.
func advance(out *Run) []Action {
	if next := nextPlannedWave(*out, -1); next >= 0 {
		if out.Waves[next].Confirm {
			hold(out, out.Waves[next].ID, "group "+out.Waves[next].ID+" starts after your confirmation")
			return nil
		}
		return openWave(out, next)
	}
	if out.Incident != nil && out.Incident.RevocationStarted {
		for i := range out.Waves {
			if !hasVerified(out.Waves[i], StageRevocation) {
				out.Waves[i].Phase = PhaseRevokingPredecessor
				return actionsFor(out.Waves[i], ActionRevokePredecessor)
			}
		}
	}
	if next := firstTakenBackWave(*out); next >= 0 {
		hold(out, out.Waves[next].ID, "services of group "+out.Waves[next].ID+" were taken back and move again after your confirmation")
		return nil
	}
	out.Status = RunComplete
	return nil
}

func hold(out *Run, waveID, reason string) {
	out.Status = RunPaused
	out.AwaitingConfirmation = waveID
	out.PauseReason = reason
}

func waveInProgress(wave RunWave) bool {
	return wave.Started && (wave.Phase == PhaseVerifyingTrust || wave.Phase == PhaseVerifyingLive ||
		wave.Phase == PhaseRevokingPredecessor)
}

func firstTakenBackWave(run Run) int {
	for i, wave := range run.Waves {
		if slices.ContainsFunc(wave.Members, func(m RunMember) bool { return m.TakenBack }) {
			return i
		}
	}
	return -1
}

// reopenTakenBack moves the taken-back members of one cohort again. Their hosts trust the
// new CA already, so only the certificate is issued and installed once more.
func reopenTakenBack(out *Run, index int) []Action {
	wave := &out.Waves[index]
	wave.Phase, wave.HaltReason = PhaseVerifyingLive, ""
	var actions []Action
	for i := range wave.Members {
		m := &wave.Members[i]
		if !m.TakenBack {
			continue
		}
		m.TakenBack, m.LiveVerifiedAt = false, nil
		m.SuccessorVerdict, m.RollbackSuccessorVerdict, m.TrafficVerdict = "", "", ""
		m.Binding.SuccessorFingerprint = ""
		m.Generation++
		actions = append(actions, Action{Kind: ActionIssueSuccessor, WaveID: wave.ID, IdentityID: m.IdentityID})
	}
	return actions
}

// rollbackActions is the unfinished restore work of the members a take-back names.
func rollbackActions(run Run, wave RunWave) []Action {
	var out []Action
	for _, m := range wave.Members {
		if m.RollbackSuccessorVerdict == "" && slices.Contains(run.TakeBack, m.IdentityID) {
			out = append(out, Action{Kind: ActionRollbackSuccessor, WaveID: wave.ID, IdentityID: m.IdentityID})
		}
	}
	return out
}

// finishTakeBackWave goes on to the next older cohort that the take-back names, or ends it
// with the run paused. The named members stay on their previous certificate until a resume.
func finishTakeBackWave(out *Run, waveIndex int, at time.Time) []Action {
	for i := waveIndex - 1; i >= 0; i-- {
		if actions := rollbackActions(*out, out.Waves[i]); len(actions) > 0 {
			out.RollbackWaveID = out.Waves[i].ID
			return actions
		}
	}
	for wi := range out.Waves {
		for mi := range out.Waves[wi].Members {
			m := &out.Waves[wi].Members[mi]
			if !slices.Contains(out.TakeBack, m.IdentityID) {
				continue
			}
			m.TakenBack = true
			if !at.IsZero() {
				stamp := at.UTC()
				m.TakenBackAt = &stamp
			}
		}
	}
	out.Status = RunPaused
	out.PauseReason = fmt.Sprintf("%d service(s) are back on their previous certificate. Resume to go on; "+
		"they move again after the groups that have not moved yet", len(out.TakeBack))
	out.TakeBack, out.RollbackWaveID, out.RollbackStage = nil, "", ""
	return nil
}

// StartTakeBack puts the named members back on the certificate they had before this run,
// while every other member stays. The run must be paused or complete, and no predecessor
// may be revoked yet.
func StartTakeBack(in Run, identityIDs []string) (Run, []Action, error) {
	if in.Incident == nil || !in.Incident.RevocationOnCommand {
		return in, nil, errors.New("migration: this run cannot take single services back; start a rollback of the run")
	}
	if in.Incident.RevocationStarted {
		return in, nil, errors.New("migration: predecessor revocation is irreversible; a replaced certificate cannot come back. " +
			"Issue a new certificate for the service instead")
	}
	if in.Status != RunPaused && in.Status != RunComplete {
		return in, nil, fmt.Errorf("migration: pause the run before you take a service back; it is %q", in.Status)
	}
	out := cloneRun(in)
	ids := slices.Clone(identityIDs)
	sort.Strings(ids)
	ids = slices.Compact(ids)
	if len(ids) == 0 {
		return in, nil, errors.New("migration: name at least one service to take back")
	}
	newest := -1
	for _, id := range ids {
		found := false
		for wi := range out.Waves {
			for mi := range out.Waves[wi].Members {
				m := &out.Waves[wi].Members[mi]
				if m.IdentityID != id {
					continue
				}
				found = true
				switch {
				case m.TakenBack:
					return in, nil, fmt.Errorf("migration: %s is back on its previous certificate already", m.Binding.Target)
				case m.SuccessorVerdict != VerdictVerified:
					return in, nil, fmt.Errorf("migration: %s has not reported that it serves the new certificate, so there is nothing to take back", m.Binding.Target)
				case m.KeptSuccessor != "":
					return in, nil, fmt.Errorf("migration: %s cannot go back: %s", m.Binding.Target, m.KeptSuccessor)
				}
				m.RollbackSuccessorVerdict = ""
				newest = max(newest, wi)
			}
		}
		if !found {
			return in, nil, fmt.Errorf("migration: %s is not a service of this run", id)
		}
	}
	out.Status, out.PauseReason, out.AwaitingConfirmation = RunRollingBack, "", ""
	out.TakeBack = ids
	out.RollbackAttempt++
	out.RollbackWaveID, out.RollbackStage = out.Waves[newest].ID, StageRollbackSuccessor
	return out, rollbackActions(out, out.Waves[newest]), nil
}

// StartRevocation revokes every replaced certificate, one cohort after another. After it
// nothing in this run can go back.
func StartRevocation(in Run) (Run, []Action, error) {
	if in.Incident == nil || !in.Incident.RevocationOnCommand {
		return in, nil, errors.New("migration: this run revokes each cohort by itself")
	}
	if in.Incident.RevocationStarted {
		return in, nil, errors.New("migration: the revocation of the replaced certificates has started already")
	}
	if in.Status != RunComplete {
		return in, nil, errors.New("migration: every service must serve its new certificate before the replaced ones are revoked. " +
			"Resume the run until it is complete, or revoke the old CA itself")
	}
	out := cloneRun(in)
	out.Incident.RevocationStarted = true
	out.Status = RunRunning
	out.Waves[0].Phase = PhaseRevokingPredecessor
	return out, actionsFor(out.Waves[0], ActionRevokePredecessor), nil
}

// KeepSuccessors marks the members that a rollback must leave on their new certificate,
// each with the reason, for example that its host keeps the previous one no longer.
func KeepSuccessors(in Run, reasons map[string]string) Run {
	out := cloneRun(in)
	for wi := range out.Waves {
		for mi := range out.Waves[wi].Members {
			if reason := reasons[out.Waves[wi].Members[mi].IdentityID]; reason != "" {
				out.Waves[wi].Members[mi].KeptSuccessor = reason
			}
		}
	}
	return out
}

func keptReasons(run Run) string {
	var reasons []string
	for _, wave := range run.Waves {
		for _, m := range wave.Members {
			if m.KeptSuccessor != "" && !slices.Contains(reasons, m.KeptSuccessor) {
				reasons = append(reasons, m.KeptSuccessor)
			}
		}
	}
	if len(reasons) == 0 {
		return ""
	}
	return ", because " + strings.Join(reasons, "; ")
}

// earlierTrust names the trust files that a cohort older than index installed or relies
// on and that has not gone back yet.
func earlierTrust(run Run, index int) map[trustTarget]bool {
	out := map[trustTarget]bool{}
	if run.Incident == nil || !run.Incident.RevocationOnCommand {
		return out
	}
	for i := range index {
		if !run.Waves[i].Started || run.Waves[i].Phase == PhaseRolledBack {
			continue
		}
		for _, m := range run.Waves[i].Members {
			if m.Binding.HasTrustStage() {
				out[trustTarget{m.Binding.RequiredAgentID, m.Binding.TrustAnchorPath}] = true
			}
		}
	}
	return out
}
