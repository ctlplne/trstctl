// SPDX-License-Identifier: BUSL-1.1

package succession

import (
	"fmt"

	"trstctl.com/trstctl/internal/crypto"
)

// KeyHandle is the legacy unscoped signer handle used by older direct minter
// fixtures. New production requests must use TenantKeyHandle so two tenants
// cannot claim the same signer key by choosing the same identity string.
func KeyHandle(identityID string, epoch uint64) string {
	return fmt.Sprintf("pcas:%s:%d", identityID, epoch)
}

// TenantIdentityKey is the isolated signer's stable custody namespace. Hashing
// the length-delimited pair avoids collisions from user-chosen identity IDs and
// keeps raw tenant/identity names out of signer filenames and floor keys. Both
// the epoch floor and key handles use this namespace; PostgreSQL RLS alone
// cannot isolate state held inside the separate signer process.
func TenantIdentityKey(tenantID, identityID string) string {
	bound := fmt.Sprintf("trstctl/pcas/tenant-identity/v2:%d:%s:%d:%s", len(tenantID), tenantID, len(identityID), identityID)
	return fmt.Sprintf("pcas:v2:%x", crypto.SHA256Sum([]byte(bound)))
}

// TenantKeyHandle identifies one tenant's in-signer key at an epoch. New
// operator-registered identities use this handle; KeyHandle remains available
// for already provisioned legacy test fixtures and their migration path.
func TenantKeyHandle(tenantID, identityID string, epoch uint64) string {
	return fmt.Sprintf("%s:%d", TenantIdentityKey(tenantID, identityID), epoch)
}

// TenantRecoveryKeyHandle names the signer-held key a recovery preparation
// generates for an epoch. It is not the epoch's key handle: a prepared but
// unapproved recovery successor must not occupy the handle an ordinary or
// workload-held succession of the same epoch generates (N0273). The signer
// binds it to TenantKeyHandle only when it mints the approved recovery record.
func TenantRecoveryKeyHandle(tenantID, identityID string, epoch uint64) string {
	return fmt.Sprintf("%s:recovery:%d", TenantIdentityKey(tenantID, identityID), epoch)
}

// TenantPendingKeyHandle names a workload-held successor key generated before
// the workload agent has approved the succession. One handle per algorithm, so
// an unapproved request cannot fix the algorithm of the epoch's key; the signer
// binds it to TenantKeyHandle only after it verifies the agent's predecessor
// co-signature over the commitment (N0273).
func TenantPendingKeyHandle(tenantID, identityID string, epoch uint64, algorithm crypto.Algorithm) string {
	return fmt.Sprintf("%s:pending:%x:%d", TenantIdentityKey(tenantID, identityID), crypto.SHA256Sum([]byte(algorithm)), epoch)
}

// TenantKEMKeyHandle names the separate, signer-held KEM key for one epoch.
// The purpose tag prevents a signing handle from being mistaken for KEM custody.
func TenantKEMKeyHandle(tenantID, identityID string, epoch uint64) string {
	return fmt.Sprintf("%s:kem:%d", TenantIdentityKey(tenantID, identityID), epoch)
}

// TenantRootHandle names the signer-held trust root shared by this tenant's
// first-use anchors and recovery transparency heads. The root never leaves
// isolated custody; relying parties pin its public key from the genesis.
func TenantRootHandle(tenantID string) string {
	return fmt.Sprintf("pcas:tenant-root:v1:%x", crypto.SHA256Sum([]byte("trstctl/pcas/root/v1:"+tenantID)))
}
