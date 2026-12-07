// SPDX-License-Identifier: BUSL-1.1

//go:build !trstctl_core

package main

import (
	"context"
	"io"
	"os"
	"os/signal"
	"syscall"

	"trstctl.com/trstctl/internal/crypto/kmswrap"
	"trstctl.com/trstctl/internal/kms/wrapadapter"
	"trstctl.com/trstctl/internal/netsec"
)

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
// the call. The cloud and HSM provider clients it links are not part of the
// core-only signer; kms_wrap_adapter_core.go refuses there, as
// ee_attach_core.go does for managed keys.
func runKMSWrapAdapter(args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) (int, bool) {
	if len(args) == 0 || args[0] != kmswrap.AdapterSubcommand {
		return 0, false
	}
	netsec.HardenProcessDefaults()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return wrapadapter.Run(ctx, args[1:], getenv, stdin, stdout, stderr), true
}
