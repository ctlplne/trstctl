// SPDX-License-Identifier: BUSL-1.1

//go:build !trstctl_core

package main

import (
	"fmt"

	managedkeysigner "trstctl.com/trstctl/ee/managedkeys/signerwiring"
	"trstctl.com/trstctl/internal/license"
	"trstctl.com/trstctl/internal/signing"
)

// appendManagedKeyOptions is the only signer composition seam that can attach
// Enterprise KMS/HSM provider implementations. Keeping it in this tagged file
// means a trstctl_core signer does not link the provider constructors at all.
func appendManagedKeyOptions(opts []signing.ServerOption, lic *license.Manager, configPath, journalDir string) ([]signing.ServerOption, error) {
	if configPath == "" {
		return opts, nil
	}
	if lic == nil || !lic.Has(license.FeatureBYOK) {
		return opts, fmt.Errorf("--managed-keys-config requires an active license with feature %s", license.FeatureBYOK)
	}
	option, err := managedkeysigner.ProviderOption(configPath, journalDir)
	if err != nil {
		return opts, err
	}
	return append(opts, option), nil
}

// appendTenantKEKOptions attaches the tenant domain KEK custody (A123): the
// signer keeps each tenant's domain KEK wrapped by an operator HSM key, or by
// a wrapper key under a cloud KMS key (OD-10), and wraps and unwraps the
// tenant's data keys itself. The closer wipes cached KMS wrapper keys and
// ends the HSM session at shutdown.
func appendTenantKEKOptions(opts []signing.ServerOption, lic *license.Manager, configPath string) ([]signing.ServerOption, func(), error) {
	if configPath == "" {
		return opts, func() {}, nil
	}
	if lic == nil || !lic.Has(license.FeatureBYOK) {
		return opts, func() {}, fmt.Errorf("--tenant-kek-config requires an active license with feature %s", license.FeatureBYOK)
	}
	option, closer, err := managedkeysigner.TenantKEKOption(configPath)
	if err != nil {
		return opts, func() {}, err
	}
	return append(opts, option), func() { _ = closer() }, nil
}

// requireKeystoreWrapLicense gates external custody of the signer's own key
// store: wrapping it with a cloud KMS or HSM key (--kms-provider,
// --kms-key-ref, --kms-wrap-command) needs the BYOK feature. A local KEK file
// (--kek) is core and never reaches this check. A license past its expiry
// still holds the feature (read-only state), so an installation that was
// licensed is never locked out of the keys it already wrapped.
func requireKeystoreWrapLicense(lic *license.Manager) error {
	if lic == nil || !lic.Has(license.FeatureBYOK) {
		return fmt.Errorf("--kms-provider, --kms-key-ref and --kms-wrap-command (key-store custody under a cloud KMS or HSM) require an active license with feature %s; pass --license, or keep the key store under a local --kek", license.FeatureBYOK)
	}
	return nil
}
