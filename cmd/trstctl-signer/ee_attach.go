// SPDX-License-Identifier: BUSL-1.1

//go:build !trstctl_core

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"trstctl.com/trstctl/ee/kms/wrapadapter"
	managedkeysigner "trstctl.com/trstctl/ee/managedkeys/signerwiring"
	"trstctl.com/trstctl/internal/crypto/kmswrap"
	"trstctl.com/trstctl/internal/license"
	"trstctl.com/trstctl/internal/netsec"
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
	return append(opts, option, heldKeyCreationGate(lic)), nil
}

// heldKeyCreationGate answers, at request time, whether a new key may be held
// in an HSM or a KMS: only while the license is not read-only.
func heldKeyCreationGate(lic *license.Manager) signing.ServerOption {
	return signing.WithHeldKeyCreationGate(func() error {
		if lic.Mode(license.FeatureBYOK) == license.ModeEnabled {
			return nil
		}
		return signing.ErrHeldKeyNotLicensed
	})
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
	return append(opts, option, heldKeyCreationGate(lic)), func() { _ = closer() }, nil
}

// requireKeystoreWrapLicense gates external custody of the signer's own key
// store: wrapping it with a cloud KMS or HSM key (--kms-provider,
// --kms-key-ref, --kms-wrap-command) needs the BYOK feature. A local KEK file
// (--kek) is core and never reaches this check. A license past its expiry still
// opens a store that is already wrapped; it refuses newCustody, which is
// wrapping a store onto a KMS or HSM key, or starting an empty one under it.
func requireKeystoreWrapLicense(lic *license.Manager, newCustody bool) error {
	if lic == nil || !lic.Has(license.FeatureBYOK) {
		return errors.New("--kms-provider, --kms-key-ref and --kms-wrap-command (key-store custody under a cloud KMS or HSM) require an active license with feature byok (Enterprise); pass --license, or keep the key store under a local --kek")
	}
	if newCustody && lic.Mode(license.FeatureBYOK) != license.ModeEnabled {
		return errors.New("the Enterprise license has lapsed: a key store already under a cloud KMS or HSM keeps working, but no store can newly be put under one; renew the license, or keep the key store under a local --kek")
	}
	return nil
}

// runKMSWrapAdapter runs the signer key store's KMS/HSM wrap adapter when args
// start with kmswrap.AdapterSubcommand, and reports that it did. The signer
// starts this mode itself, as a separate child process, through
// internal/crypto/kmswrap; the process that holds signing keys only reads the
// wrapped result from the child's stdout.
//
// It deliberately reads no signer flag and opens no key store, listener or
// signer hardening path, so the adapter process never holds signing keys. It
// keeps the protections the retired trstctl-kms-wrap program applied: the
// runtime distrust list on the default transport, and SIGINT/SIGTERM ending
// the call. It asks no license: moving a key store back out of a KMS or HSM
// must always be possible, and the signer, not this child, decides what may be
// put there. The provider clients it links are not part of the core-only
// signer, where ee_attach_core.go refuses.
func runKMSWrapAdapter(args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) (int, bool) {
	if len(args) == 0 || args[0] != kmswrap.AdapterSubcommand {
		return 0, false
	}
	netsec.HardenProcessDefaults()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return wrapadapter.Run(ctx, args[1:], getenv, stdin, stdout, stderr), true
}
