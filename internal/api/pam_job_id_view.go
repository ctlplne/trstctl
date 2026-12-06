// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/tenantview"
)

// shownJobID masks an outbox row ID for a response. It returns a new pointer,
// so the stored value is unchanged. Use it only when a response is shaped.
func shownJobID(tenantID string, id *int64) *int64 {
	if id == nil {
		return nil
	}
	v := tenantview.MaskID(tenantID, tenantview.OutboxID, *id)
	return &v
}

func shownServiceDependentScan(tenantID string, v store.ServiceDependentScan) store.ServiceDependentScan {
	v.OutboxID, v.ReceiptJobID = shownJobID(tenantID, v.OutboxID), shownJobID(tenantID, v.ReceiptJobID)
	return v
}

func shownServiceDependentStep(tenantID string, v store.ServiceDependentStep) store.ServiceDependentStep {
	v.OutboxID, v.ReceiptJobID = shownJobID(tenantID, v.OutboxID), shownJobID(tenantID, v.ReceiptJobID)
	return v
}

func shownWindowsLocalAccountScan(tenantID string, v store.WindowsLocalAccountScan) store.WindowsLocalAccountScan {
	v.OutboxID, v.ReceiptJobID = shownJobID(tenantID, v.OutboxID), shownJobID(tenantID, v.ReceiptJobID)
	return v
}
