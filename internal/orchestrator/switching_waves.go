// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"fmt"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// Renewal waves of a switching import (A265). A row moved to trstctl gets the
// one identity trstctl keeps for it: its ID is derived from the import and the
// row, so a second wave, a retried cutover or a wave after a rollback finds the
// same identity and trstctl never holds two renewals for one certificate.

// SwitchingRowIdentityID is the identity trstctl keeps for an imported row.
func SwitchingRowIdentityID(tenantID, importID string, row int) string {
	return uuid.NewSHA1(uuid.NameSpaceOID, []byte(fmt.Sprintf("switching-row-identity\x00%s\x00%s\x00%d", tenantID, importID, row))).String()
}

// SwitchingWaveID is the wave a cutover command records: the same command
// retried records the same wave.
func SwitchingWaveID(tenantID, importID, command string) string {
	return uuid.NewSHA1(uuid.NameSpaceOID, []byte("switching-wave\x00"+tenantID+"\x00"+importID+"\x00"+command)).String()
}

// RecordSwitchingWaveCutOver records a wave and the identity of each row.
func (o *Orchestrator) RecordSwitchingWaveCutOver(ctx context.Context, tenantID string, wave projections.SwitchingWaveCutOver, authority *store.SwitchingWaveAuthority) error {
	id := switchingEventID(wave.WaveID, "cut_over")
	if authority == nil {
		return o.emitSwitching(ctx, tenantID, id, projections.EventSwitchingWaveCutOver, wave)
	}
	return o.emitSwitchingVersion(ctx, tenantID, id, projections.EventSwitchingWaveCutOver, projections.SwitchingWaveAuthorityVersion,
		projections.SwitchingWaveCutOverAtAuthority{SwitchingWaveCutOver: wave, Authority: *authority})
}

// RecordReviewedSwitchingWave records the exact rows a fresh operator session can resume.
func (o *Orchestrator) RecordReviewedSwitchingWave(ctx context.Context, tenantID string, wave projections.SwitchingWaveCutOverWithReview) error {
	return o.emitSwitchingVersion(ctx, tenantID, switchingEventID(wave.WaveID, "cut_over"),
		projections.EventSwitchingWaveCutOver, projections.SwitchingWaveReviewVersion, wave)
}

// RecordSwitchingWaveCompleted makes later retries read the finished receipt, including after a restart.
func (o *Orchestrator) RecordSwitchingWaveCompleted(ctx context.Context, tenantID, waveID string) error {
	return o.emitSwitching(ctx, tenantID, switchingEventID(waveID, "completed"), projections.EventSwitchingWaveCompleted, projections.SwitchingWaveCompleted{WaveID: waveID})
}

// RecordSwitchingWaveRolledBack records that a wave's rows are watch-only again.
func (o *Orchestrator) RecordSwitchingWaveRolledBack(ctx context.Context, tenantID string, rolled projections.SwitchingWaveRolledBackWithCount) error {
	if rolled.Withdrawn < 0 {
		return fmt.Errorf("orchestrator: negative rollback withdrawal count")
	}
	return o.emitSwitchingVersion(ctx, tenantID, switchingEventID(rolled.WaveID, "rolled_back"),
		projections.EventSwitchingWaveRolledBack, projections.SwitchingWaveWithdrawalVersion, rolled)
}
