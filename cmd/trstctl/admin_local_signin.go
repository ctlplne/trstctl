// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/hostadmin"
	"trstctl.com/trstctl/internal/server"
)

const adminUsage = `usage: trstctl admin local-signin enable
       trstctl admin local-signin reset <username>
       trstctl admin key-backup create|verify|restore --kit <file>`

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
		req := hostadmin.Request{Operation: hostadmin.LocalEnable, IdempotencyKey: getenv("TRSTCTL_HOST_COMMAND_ID")}
		live, err := server.CallHostAdmin(ctx, cfg, req, func(hostadmin.Metadata, []byte) error { return nil })
		if err != nil {
			return err
		}
		if !live {
			if err := server.RunLocalSigninEnable(ctx, cfg); err != nil {
				return err
			}
		}
		_, err = fmt.Fprintln(stdout, "Local administrator sign-in is enabled.")
		return err
	}
	reason := ""
	if len(args) == 5 && args[3] == "--reason" {
		args, reason = args[:3], strings.TrimSpace(args[4])
	}
	if len(args) < 2 || args[0] != "local-signin" || args[1] != "reset" || len(args) != 3 {
		return errors.New(adminUsage)
	}
	hostUser, hostName := hostCommandIdentity()
	cfg, err := config.Load(getenv)
	if err != nil {
		return fmt.Errorf("configuration: %w", err)
	}
	writeReset := func(meta hostadmin.Metadata, link []byte) error {
		// The link goes to stdout only, once, and is never logged; the guidance goes
		// to stderr so `... | read LINK` captures the bare link.
		_, _ = fmt.Fprintf(stderr, "Cleared the sign-in failure counters for %q and issued a single-use passphrase reset link.\n", args[2])
		_, _ = fmt.Fprintf(stderr, "It works once and expires at %s. Open it in a browser to set a new passphrase; that ends every session of the account.\n",
			meta.ExpiresAt.UTC().Format(time.RFC3339))
		if meta.Fingerprint != "" {
			_, _ = fmt.Fprintf(stderr, "Server certificate SHA-256: %s\n", meta.Fingerprint)
		}
		if _, err := stdout.Write(link); err != nil {
			return err
		}
		_, err := stdout.Write([]byte("\n"))
		return err
	}
	req := hostadmin.Request{Operation: hostadmin.LocalReset, Username: args[2], Reason: reason, HostUser: hostUser, HostName: hostName, IdempotencyKey: getenv("TRSTCTL_HOST_COMMAND_ID")}
	if live, err := server.CallHostAdmin(ctx, cfg, req, writeReset); live || err != nil {
		return err
	}
	res, err := server.RunLocalSigninReset(ctx, cfg, server.LocalResetOptions{Username: args[2], Reason: reason, HostUser: hostUser, HostName: hostName})
	if err != nil {
		return err
	}
	defer secret.Wipe(res.Link)
	return writeReset(hostadmin.Metadata{ExpiresAt: res.ExpiresAt, Fingerprint: res.Fingerprint}, res.Link)
}
