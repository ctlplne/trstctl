// SPDX-License-Identifier: BUSL-1.1

package managedkeystate

import "strings"

// MaxTenantKeyLimit bounds a configured per-tenant limit.
const MaxTenantKeyLimit = 100000

// DefaultTenantKeyLimit is how many keys one tenant may hold under a provider
// when the deployment sets no limit. A device has a small, shared key space:
// a TPM offers at most a few dozen persistent handles and a YubiHSM 2 holds
// 256 objects, so one tenant must not be able to take all of it. A cloud KMS
// has no such ceiling, but every key is billed.
func DefaultTenantKeyLimit(provider string) int {
	switch canonicalProvider(provider) {
	case "tpm2":
		return 4
	case "yubihsm2":
		return 16
	case "pkcs11":
		return 32
	default:
		return 100
	}
}

// TenantKeyLimit is the limit for provider: the configured value when the
// deployment set one, else the default. Configured names may use any spelling
// the configuration accepts.
func TenantKeyLimit(configured map[string]int, provider string) int {
	want := canonicalProvider(provider)
	for name, limit := range configured {
		if canonicalProvider(name) == want && limit > 0 {
			return limit
		}
	}
	return DefaultTenantKeyLimit(want)
}

// HoldsProviderCapacity reports whether a key in state still occupies the
// provider: only a destroyed key has given its slot back. A cloud key queued
// for deletion still exists and is still billed.
func HoldsProviderCapacity(state string) bool {
	return state != "zeroized"
}

func canonicalProvider(provider string) string {
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case "", "aws", "aws-kms":
		return "aws-kms"
	case "azure", "azure-kv", "azure-key-vault", "azure-managed-hsm":
		return "azure-key-vault"
	case "gcp", "gcp-kms":
		return "gcp-kms"
	case "pkcs11", "pkcs#11":
		return "pkcs11"
	case "tpm", "tpm2":
		return "tpm2"
	case "yubihsm", "yubihsm2":
		return "yubihsm2"
	default:
		return strings.ToLower(strings.TrimSpace(provider))
	}
}
