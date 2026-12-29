// SPDX-License-Identifier: BUSL-1.1

package enrollmentdiag

// These local classes describe an observation, never permission to repeat a
// signing operation. No response body or URL is part of a diagnostic.
const (
	VaultSigningRefused = "external_ca_vault_request_refused"
	VaultSigningDenied  = "external_ca_vault_access_denied"
	VaultSigningRoute   = "external_ca_vault_route_missing"
	VaultSigningUnknown = "external_ca_vault_result_unconfirmed"
)

// A signed leaf that failed policy must never count as evidence that Vault
// refused to sign. Keep it separate from the Vault recovery allowlist.
const SignedProfileRefused = "external_ca_profile_refused"

// ExternalRefused is a CA's refusal that does not change by waiting.
const ExternalRefused = "external_ca_refused"

func ExternalSigningClasses() []string {
	return append(VaultSigningClasses(), SignedProfileRefused, ExternalRefused)
}
func ExternalSigningClass(value string) string {
	if value == SignedProfileRefused || value == ExternalRefused {
		return value
	}
	return VaultSigningClass(value)
}

// VaultSigningClasses returns a fresh copy for the worker and read-side filters.
func VaultSigningClasses() []string {
	return []string{VaultSigningRefused, VaultSigningDenied, VaultSigningRoute, VaultSigningUnknown}
}

// VaultSigningClass discards all other values, including arbitrary connector text.
func VaultSigningClass(value string) string {
	for _, code := range VaultSigningClasses() {
		if code == value {
			return code
		}
	}
	return ""
}
