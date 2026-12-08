// SPDX-License-Identifier: BUSL-1.1

package projections

import "trstctl.com/trstctl/internal/events"

// EventSignerTrustAutoProvisioned records that a child-mode control plane ran
// the signer's own one-shot provisioning command to install its AGID
// reachability-verdict public key as signer trust on first boot. It is an
// audit-only event: no read model is built from it. The payload names the key
// and its SHA-256 fingerprint; it never carries key material.
const EventSignerTrustAutoProvisioned = "signer.trust.auto_provisioned"

// SignerTrustAutoProvisioned is the payload of signer.trust.auto_provisioned.
type SignerTrustAutoProvisioned struct {
	KeyID       string `json:"key_id"`
	Fingerprint string `json:"fingerprint"`
	Mode        string `json:"mode"`
}

func init() {
	knownSchemaVersions[EventSignerTrustAutoProvisioned] = map[int]bool{1: true}
}

// signerTrustAutoProvisionedPrivacyPolicy classifies every field as an opaque
// exact value: a key identifier, a public-key digest and a topology label.
func signerTrustAutoProvisionedPrivacyPolicy() events.PrivacyEventPolicy {
	const opaque = events.PrivacyFieldOpaqueExact
	return privacyRules(
		privacyRule("/key_id", opaque), privacyRule("/fingerprint", opaque), privacyRule("/mode", opaque),
	)
}
