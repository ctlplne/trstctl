// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"encoding/json"

	"trstctl.com/trstctl/internal/succession"
)

// RewrapDataKeysForTest drives the data half of a KEM re-wrap directly, so a
// test can prove the per-target receipts and the stage completion without the
// paired-signing mint that needs a live signer.
func (w *BreadthWorker) RewrapDataKeysForTest(ctx context.Context, tenantID, identityID string, predecessorEpoch uint64, stages []string, requestID string, requestDigest []byte, inventorySequence uint64, emptyAttested bool) error {
	return w.rewrapDataKeys(ctx, tenantID, kemRewrapPayload{
		IdentityID: identityID, PredecessorEpoch: predecessorEpoch,
		SuccessorKEMHandle: succession.TenantKEMKeyHandle(tenantID, identityID, predecessorEpoch+1), Stages: stages,
		EmptyInventoryAttested: emptyAttested,
	}, inventorySequence, requestID, requestDigest)
}

// SetKEMRewrapPageSizeForTest shrinks the re-wrap page so a small inventory
// crosses page boundaries; it returns a func that restores the old size.
func SetKEMRewrapPageSizeForTest(n int) func() {
	old := kemRewrapPageSize
	kemRewrapPageSize = n
	return func() { kemRewrapPageSize = old }
}

// RecordKEMRewrapRequestForTest runs the request half of a queued KEM re-wrap:
// it binds the payload's inventory snapshot (reference, raw position from an
// older replica, or none) and records the request event, as the worker does
// before the paired mint. It returns the digest every later event carries and
// the raw position that bounds the re-wrap.
func (w *BreadthWorker) RecordKEMRewrapRequestForTest(ctx context.Context, tenantID, identityID string, predecessorEpoch uint64, stages []string, requestID string, inventorySequence uint64, emptyAttested bool) ([]byte, uint64, error) {
	p := kemTestPayload(tenantID, identityID, predecessorEpoch, stages, inventorySequence, emptyAttested)
	bound, err := w.bindKEMRewrapRequest(ctx, tenantID, requestID, p)
	if err != nil {
		return nil, 0, err
	}
	if err := w.recordKEMRewrapRequest(ctx, tenantID, identityID, predecessorEpoch, requestID, bound, stages, emptyAttested); err != nil {
		return nil, 0, err
	}
	return bound.digest, bound.inventory, nil
}

func kemTestPayload(tenantID, identityID string, predecessorEpoch uint64, stages []string, inventorySequence uint64, emptyAttested bool) kemRewrapPayload {
	return kemRewrapPayload{
		IdentityID: identityID, PredecessorEpoch: predecessorEpoch,
		PredecessorHandle:   succession.TenantKeyHandle(tenantID, identityID, predecessorEpoch),
		SuccessorSignHandle: succession.TenantKeyHandle(tenantID, identityID, predecessorEpoch+1),
		SuccessorKEMHandle:  succession.TenantKEMKeyHandle(tenantID, identityID, predecessorEpoch+1),
		Stages:              stages, InventorySequence: inventorySequence, EmptyInventoryAttested: emptyAttested,
	}
}

// KEMRewrapRequestJSONForTest is the request JSON the worker digests for a
// queued payload with the given inventory field.
func KEMRewrapRequestJSONForTest(tenantID, identityID string, predecessorEpoch uint64, stages []string, inventorySequence uint64, emptyAttested bool) ([]byte, error) {
	return json.Marshal(kemTestPayload(tenantID, identityID, predecessorEpoch, stages, inventorySequence, emptyAttested))
}
