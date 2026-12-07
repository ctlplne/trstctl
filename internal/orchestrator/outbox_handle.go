// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"encoding/binary"

	trstcrypto "trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/projections"
)

// OpaqueOutboxHandle is the tenant-visible stand-in for an outbox row (M0067).
// The outbox id is one deployment-wide IDENTITY sequence, so showing it to a
// tenant leaks how much outbound work every tenant has queued. The handle is
// a positive 63-bit digest of the tenant and the row's idempotency key: stable
// for the row, unique in practice, and carrying no count.
func OpaqueOutboxHandle(tenantID, idempotencyKey string) int64 {
	sum := trstcrypto.SHA256Sum([]byte("trstctl/outbox-handle/v1\x00" + tenantID + "\x00" + idempotencyKey))
	// #nosec G115 -- the top bit is cleared first, so the value fits int64 (CWE-190)
	if h := int64(binary.BigEndian.Uint64(sum[:8]) &^ (1 << 63)); h != 0 {
		return h
	}
	return 1
}

// sameOutboxRow reports whether two event outbox fields, each in either shape
// (raw row ID or the tenant's keyed reference), name the same row (C0543).
func sameOutboxRow(tenantID string, a, b int64) bool {
	ra, oka := projections.OutboxRowID(tenantID, a)
	rb, okb := projections.OutboxRowID(tenantID, b)
	return oka && okb && ra == rb
}

// requestSchemaVersionOK reports whether a retained request event carries one of
// the two envelope versions of its type: the version that named the outbox row
// by its raw ID, or the one that names it by the tenant's reference (C0543).
func requestSchemaVersionOK(version, legacy, ref int) bool {
	return version == legacy || version == ref
}

// deliveryReceiptSchemaVersionOK reports whether a retained queued-receipt event
// is one this binary writes or an older replica wrote: the raw-row version 1 or
// the reference version.
func deliveryReceiptSchemaVersionOK(version int) bool {
	return version == 1 || version == projections.ConnectorDeliveryRefSchemaVersion
}
