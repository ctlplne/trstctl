// SPDX-License-Identifier: BUSL-1.1

//go:build trstctl_core

package main

import (
	"fmt"
	"io"

	"trstctl.com/trstctl/internal/crypto/kmswrap"
	"trstctl.com/trstctl/internal/license"
	"trstctl.com/trstctl/internal/signing"
)

// appendManagedKeyOptions is inert in the core-only artifact. The provider
// implementation file is excluded by the same build tag, so this refusal cannot
// accidentally retain AWS/Azure/GCP/PKCS11/TPM/YubiHSM constructors in the link.
func appendManagedKeyOptions(opts []signing.ServerOption, _ *license.Manager, configPath, _ string) ([]signing.ServerOption, error) {
	if configPath != "" {
		return opts, fmt.Errorf("--managed-keys-config is unavailable in the trstctl_core signer")
	}
	return opts, nil
}

// appendTenantKEKOptions is inert in the core-only artifact: HSM-backed tenant
// KEK custody is an Enterprise capability.
func appendTenantKEKOptions(opts []signing.ServerOption, _ *license.Manager, configPath string) ([]signing.ServerOption, func(), error) {
	if configPath != "" {
		return opts, func() {}, fmt.Errorf("--tenant-kek-config is unavailable in the trstctl_core signer")
	}
	return opts, func() {}, nil
}

// requireKeystoreWrapLicense refuses in the core-only artifact: key-store
// custody under a cloud KMS or HSM is an Enterprise capability. Use --kek.
func requireKeystoreWrapLicense(*license.Manager, bool) error {
	return fmt.Errorf("--kms-provider, --kms-key-ref and --kms-wrap-command are unavailable in the trstctl_core signer; keep the key store under a local --kek")
}

// runKMSWrapAdapter refuses in the core-only artifact: the KMS/HSM provider
// clients are excluded from its link, and key-store custody under a cloud KMS
// or HSM is an Enterprise capability (requireKeystoreWrapLicense).
func runKMSWrapAdapter(args []string, _ func(string) string, _ io.Reader, _, stderr io.Writer) (int, bool) {
	if len(args) == 0 || args[0] != kmswrap.AdapterSubcommand {
		return 0, false
	}
	_, _ = fmt.Fprintln(stderr, "trstctl-signer kms-wrap: unavailable in the trstctl_core signer; keep the key store under a local --kek")
	return 2, true
}
