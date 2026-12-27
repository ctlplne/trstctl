// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/firstrun"
)

// runSetupLink serves `trstctl setup-link`: it prints the one-time first
// administrator link the running service wrote to its private link file. It
// reads only that file, never the datastore or the event log, so it works while
// the service runs, including with the embedded event store.
func runSetupLink(_ context.Context, args []string, getenv func(string) string, stdout io.Writer) error {
	return runSetupLinkAt(args, getenv, stdout, time.Now())
}

func runSetupLinkAt(args []string, getenv func(string) string, stdout io.Writer, now time.Time) error {
	if len(args) != 0 {
		return errors.New("usage: trstctl setup-link")
	}
	cfg, err := config.Load(getenv)
	if err != nil {
		return fmt.Errorf("configuration: %w", err)
	}
	if !cfg.Setup.FirstRunEnabled() {
		return errors.New("first-run setup is off (setup.first_run=off), so no setup link is issued")
	}
	path := cfg.Setup.LinkFile
	link, err := firstrun.ReadLinkFile(path)
	if errors.Is(err, firstrun.ErrNoLink) {
		if firstrun.IsMarkedClaimed(path) {
			_, werr := fmt.Fprintln(stdout, "This install is already set up. There is no setup link; sign in at the console.")
			return werr
		}
		return fmt.Errorf("no setup link found at %s. If the service has not started yet, start it. "+
			"If it is running, the install may already be set up, or the setup secret may have been delivered another way "+
			"(a terminal, or setup.secret_file). Restart the service to issue a new link while the install is unclaimed", path)
	}
	if err != nil {
		return err
	}
	defer link.Wipe()
	if !now.Before(link.ExpiresAt) {
		return fmt.Errorf("the setup link expired at %s. Restart the service to issue a new one",
			link.ExpiresAt.UTC().Format(time.RFC3339))
	}
	// Written as bytes so no string copy of the link is made.
	_, _ = stdout.Write(link.URL)
	_, _ = stdout.Write([]byte("\n"))
	_, _ = fmt.Fprintf(stdout, "Expires: %s\n", link.ExpiresAt.UTC().Format(time.RFC3339))
	if link.Note != "" {
		_, _ = fmt.Fprintln(stdout, link.Note)
	}
	if link.Fingerprint != "" {
		_, _ = fmt.Fprintf(stdout, "Server certificate SHA-256: %s\n", link.Fingerprint)
		if cfg.Server.TLS.Mode == config.TLSFile {
			_, _ = fmt.Fprintln(stdout, "This is the certificate in server.tls.cert_file. Behind a load balancer or proxy, the browser shows that one's certificate instead.")
		} else {
			_, _ = fmt.Fprintln(stdout, "Your browser will warn about the certificate because the built-in certificate is self-signed; that is expected.")
		}
	}
	return nil
}
