// SPDX-License-Identifier: BUSL-1.1

package reconcile

import (
	"context"
	"fmt"
	"time"

	"trstctl.com/trstctl/internal/reconcile/canon"
	"trstctl.com/trstctl/internal/reconcile/quarantine"
	"trstctl.com/trstctl/internal/reconcile/rounds"
	"trstctl.com/trstctl/internal/reconcile/witness"
	"trstctl.com/trstctl/internal/server"
)

// witnessEmitter is the production rounds.DisagreementSink (epic C4): the seam
// that turns a detected digest disagreement into a signed, recorded witness and
// hands it to quarantine admission.
//
// Before C4 nothing implemented this step. The scheduler detected two
// authorities committing to different state and appended NOTHING; witness.Build,
// witness.Sign, Recorder.RecordWitness and quarantine ObserveWitness all existed
// with no production caller. XREC could detect disagreement and had no way to
// say so, durably or otherwise.
type witnessEmitter struct {
	signer     server.SignerProvider
	recorder   *witness.Recorder
	quarantine *quarantine.Manager
	now        func() time.Time
	// operations, when set, names the unfinished trstctl operation behind a
	// key only a provider holds (A168-L4).
	operations unfinishedOperations
}

// RecordAgreement releases the quarantines a round in which every compared
// authority agreed has resolved (N0054). The round's agreement event is already
// recorded, so each release is explicable by it.
func (e *witnessEmitter) RecordAgreement(ctx context.Context, a rounds.Agreement) error {
	if e == nil || e.quarantine == nil {
		return nil
	}
	if _, err := e.quarantine.ReleaseConverged(ctx, quarantine.Convergence{
		TenantID: a.TenantID, RoundID: a.RoundID, Authorities: a.Authorities, AgreedAt: a.AgreedAt.Unix(),
	}); err != nil {
		return fmt.Errorf("xrec runtime: release converged quarantine: %w", err)
	}
	return nil
}

func (e *witnessEmitter) RecordDisagreement(ctx context.Context, d rounds.Disagreement) error {
	if e == nil || e.recorder == nil {
		return fmt.Errorf("xrec runtime: witness recorder is not configured")
	}
	if e.signer == nil || e.signer.Client() == nil {
		// XREC-02: witnesses are signed inside the isolated signer or not at
		// all. An unsigned witness would be a divergence claim nobody can
		// verify offline, which is the class of evidence this system refuses
		// to produce.
		return fmt.Errorf("xrec runtime: signer is not configured, cannot witness disagreement")
	}
	left, right := planeState(d.Left), planeState(d.Right)
	sign := func(notes map[string]string) (witness.SignedWitness, string, error) {
		body, err := witness.Build(witness.BuildRequest{
			RoundID:     d.RoundID,
			TenantID:    d.TenantID,
			SpecVersion: canon.SpecVersionV1,
			Left:        left,
			Right:       right,
			GeneratedAt: e.now().Unix(),
			Notes:       notes,
		})
		if err != nil {
			return witness.SignedWitness{}, rounds.WitnessStageBuild, fmt.Errorf("xrec runtime: build witness: %w", err)
		}
		signed, err := witness.Sign(ctx, e.signer.Client(), body, "")
		if err != nil {
			return witness.SignedWitness{}, rounds.WitnessStageSign, fmt.Errorf("xrec runtime: sign witness: %w", err)
		}
		return signed, "", nil
	}
	notes := explainPresence(ctx, e.operations, d.TenantID, d.Left.Set, d.Right.Set)
	signed, stage, err := sign(notes)
	if err != nil && len(notes) != 0 && ctx.Err() == nil {
		// N0051: the notes only explain a divergence. If they are what keeps
		// the witness from being built or signed, the witness goes out bare.
		signed, stage, err = sign(nil)
	}
	if err != nil {
		return &rounds.WitnessStageError{Stage: stage, Err: err}
	}
	evidence, err := witness.EvidenceFromSignedWitness(signed)
	if err != nil {
		return &rounds.WitnessStageError{Stage: rounds.WitnessStageBuild, Err: fmt.Errorf("xrec runtime: witness evidence: %w", err)}
	}
	// The key is deterministic per (round, pair): a replayed or retried round
	// re-derives the same key and the ledger append no-ops (AN-5), so one
	// disagreement is one witness however many times the round is retried.
	pair := left.AuthorityID + ":" + right.AuthorityID
	if _, err := e.recorder.RecordWitness(ctx,
		"xrec-round-witness:"+d.RoundID+":"+pair,
		evidence, d.Left.Digest, d.Right.Digest); err != nil {
		return &rounds.WitnessStageError{Stage: rounds.WitnessStageRecord, Err: fmt.Errorf("xrec runtime: record witness: %w", err)}
	}
	if e.quarantine != nil {
		// Witness in the ledger first, THEN admission: a quarantine decision
		// must always be explicable by a recorded witness, never the reverse.
		if _, err := e.quarantine.ObserveWitness(ctx,
			"xrec-round-quarantine:"+d.RoundID+":"+pair, evidence); err != nil {
			return &rounds.WitnessStageError{Stage: rounds.WitnessStageAdmit, Err: fmt.Errorf("xrec runtime: quarantine observe witness: %w", err)}
		}
	}
	return nil
}

func planeState(p rounds.PlaneObservation) witness.PlaneState {
	return witness.PlaneState{
		AuthorityID: p.Digest.Body.AuthorityID,
		Set:         p.Set,
		Tree:        p.Tree,
		Digest:      p.Digest,
	}
}
