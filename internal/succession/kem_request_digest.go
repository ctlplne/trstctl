// SPDX-License-Identifier: BUSL-1.1

package succession

import "trstctl.com/trstctl/internal/crypto"

// kemRewrapRequestDigestDomainV2 separates the version 2 request digest from
// the plain SHA-256 that version 1 used, so the same request bytes can never be
// read as either.
const kemRewrapRequestDigestDomainV2 = "trstctl.pcas.kem-rewrap.request-digest/v2\x00"

// KEMRewrapRequestDigest is the digest every event of one KEM re-wrap request
// (requested, recorded, receipts, stage completions) and the job row bind
// themselves to. requestJSON is the request exactly as the API marshals it and
// the worker re-marshals it, with its inventory_sequence field as the event
// schema version names it.
//
//   - Version 1 (KEMRewrapRequestedSchemaV1): SHA-256 of requestJSON. The JSON
//     carries the RAW inventory position. That is a counter of every tenant's
//     activity, and the digest sits in tenant-readable events, so a tenant that
//     knows the other fields could confirm a guess of the position by hashing
//     it. Existing v1 events keep this digest and keep verifying.
//   - Version 2 (KEMRewrapRequestedSchemaV2): SHA-256 over the domain label and
//     requestJSON, where the JSON carries the tenant's keyed reference. A guess
//     of the raw position no longer reproduces the digest, and the keyed
//     reference is no more than the tenant already reads in the event.
//
// Nothing signed or externally verified depends on this digest: the signer
// derives the paired-mint commitment itself and no caller-chosen digest crosses
// its socket (breadth_worker handleKEMRewrap), and the retirement gate reads
// only whether a job row's digest is set.
func KEMRewrapRequestDigest(schemaVersion int, requestJSON []byte) []byte {
	if schemaVersion >= KEMRewrapRequestedSchemaV2 {
		return crypto.SHA256Sum(append([]byte(kemRewrapRequestDigestDomainV2), requestJSON...))
	}
	return crypto.SHA256Sum(requestJSON)
}
