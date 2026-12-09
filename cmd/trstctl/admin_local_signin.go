// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/server"
)

const adminLocalSigninUsage = "usage: trstctl admin local-signin enable | reset <username>"

// runAdmin serves `trstctl admin ...`, the host-side administration commands.
func runAdmin(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer) error {
	if len(args) > 0 && args[0] == "key-backup" {
		return runKeyBackup(args[1:], getenv, stdout, stderr)
	}
	if len(args) == 2 && args[0] == "local-signin" && args[1] == "enable" {
		cfg, err := config.Load(getenv)
		if err != nil {
			return fmt.Errorf("configuration: %w", err)
		}
		if err = server.RunLocalSigninEnable(ctx, cfg); err != nil {
			return err
		}
		_, err = fmt.Fprintln(stdout, "Local administrator sign-in is enabled.")
		return err
	}
	if len(args) < 2 || args[0] != "local-signin" || args[1] != "reset" || len(args) != 3 {
		return errors.New(adminLocalSigninUsage)
	}
	cfg, err := config.Load(getenv)
	if err != nil {
		return fmt.Errorf("configuration: %w", err)
	}
	res, err := server.RunLocalSigninReset(ctx, cfg, server.LocalResetOptions{Username: args[2]})
	if err != nil {
		return err
	}
	defer secret.Wipe(res.Link)
	// The link goes to stdout only, once, and is never logged; the guidance goes
	// to stderr so `... | read LINK` captures the bare link.
	_, _ = fmt.Fprintf(stderr, "Cleared the sign-in failure counters for %q and issued a single-use passphrase reset link.\n", args[2])
	_, _ = fmt.Fprintf(stderr, "It works once and expires at %s. Open it in a browser to set a new passphrase; that ends every session of the account.\n",
		res.ExpiresAt.UTC().Format(time.RFC3339))
	if res.Fingerprint != "" {
		_, _ = fmt.Fprintf(stderr, "Server certificate SHA-256: %s\n", res.Fingerprint)
	}
	if _, err := stdout.Write(res.Link); err != nil {
		return err
	}
	_, err = stdout.Write([]byte("\n"))
	return err
}
