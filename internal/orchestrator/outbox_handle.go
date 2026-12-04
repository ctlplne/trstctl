// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"encoding/binary"

	trstcrypto "trstctl.com/trstctl/internal/crypto"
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
