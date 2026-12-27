// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// ErrNoRenewalCertificate ends a renewal that has nothing to start from. Trying the same
// command again cannot find a certificate.
var ErrNoRenewalCertificate = errors.New("orchestrator: there is no certificate to renew")

// MoveTakenBackPause starts the pause reason of a rollback that takes a move back. Such a
// pause ends with the replacement and is not carried to the original, which is renewed as
// it was before the move.
const MoveTakenBackPause = "move taken back: "

// operatorRollbackPause starts the pause reason of a rollback of one destination.
const operatorRollbackPause = "operator rollback: "

// EndRestoredReplacements ends every replacement whose site the host put back on the
// original certificate. Repeating it changes nothing, so it also repairs installations
// that were left in this state.
func (o *Orchestrator) EndRestoredReplacements(ctx context.Context, tenantID string) error {
	rows, err := o.store.ListUnfinishedReplacements(ctx, tenantID, "")
	if err != nil {
		return err
	}
	var failures []error
	for _, row := range rows {
		if row.Restored {
			failures = append(failures, o.EndReplacement(ctx, tenantID, row))
		}
	}
	return errors.Join(failures...)
}

// EndReplacement hands a site back to the original identity. A rollback of one
// destination holds renewal on purpose, so the hold moves to the original, where the site
// shows it and it can be resumed.
func (o *Orchestrator) EndReplacement(ctx context.Context, tenantID string, row store.UnfinishedReplacement) error {
	if reason, held := strings.CutPrefix(row.PauseReason, operatorRollbackPause); held && row.TargetID != "" {
		if err := o.PauseIdentityRenewal(ctx, tenantID, row.OriginalID, row.TargetID, operatorRollbackPause+reason); err != nil {
			return fmt.Errorf("orchestrator: keep renewal paused on the original: %w", err)
		}
	}
	why := "the host restored the certificate of the original"
	if !row.Restored {
		why = "it was never installed"
	}
	payload, err := json.Marshal(projections.IdentityReplacementEnded{IdentityID: row.IdentityID,
		OriginalID: row.OriginalID, TargetID: row.TargetID, Reason: why})
	if err != nil {
		return err
	}
	_, err = o.emit(ctx, projections.EventIdentityReplacementEnded, tenantID, payload)
	return err
}
