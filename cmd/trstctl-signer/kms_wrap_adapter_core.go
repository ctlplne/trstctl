// SPDX-License-Identifier: BUSL-1.1

//go:build trstctl_core

package main

import (
	"fmt"
	"io"

	"trstctl.com/trstctl/internal/crypto/kmswrap"
)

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
