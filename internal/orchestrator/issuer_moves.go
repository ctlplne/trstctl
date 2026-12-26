// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"encoding/json"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/projections"
)

// IssuerMoveID names the move a principal started from one reviewed preview. The same
// review always names the same move, so a second press or a second browser continues it.
func IssuerMoveID(tenantID, principal, previewDigest string) string {
	return uuid.NewSHA1(uuid.NameSpaceOID, []byte("issuer-move\x00"+tenantID+"\x00"+principal+"\x00"+previewDigest)).String()
}

// RecordIssuerMoveStarted records the reviewed sites of a move.
func (o *Orchestrator) RecordIssuerMoveStarted(ctx context.Context, tenantID string, started projections.IssuerMoveStarted) error {
	data, err := json.Marshal(started)
	if err != nil {
		return err
	}
	_, err = o.emit(ctx, projections.EventIssuerMoveStarted, tenantID, data)
	return err
}

// RecordIssuerMoveSite records what creating one site's binding answered.
func (o *Orchestrator) RecordIssuerMoveSite(ctx context.Context, tenantID string, site projections.IssuerMoveSiteRecorded) error {
	data, err := json.Marshal(site)
	if err != nil {
		return err
	}
	_, err = o.emit(ctx, projections.EventIssuerMoveSiteRecorded, tenantID, data)
	return err
}
