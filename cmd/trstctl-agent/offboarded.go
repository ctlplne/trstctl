// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"strings"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Offboarding cannot be undone: the name stays retired and the certificate is
// refused for good. An agent that goes on asking only fills two logs.

var errAgentOffboarded = errors.New("this agent has been offboarded")

// offboardedSuffix marks what an offboarded registration left on the host.
const offboardedSuffix = ".offboarded"

// offboardedAnswer reports whether the control plane answered that this agent is offboarded.
func offboardedAnswer(err error) bool {
	return err != nil && status.Code(err) == codes.PermissionDenied && strings.Contains(status.Convert(err).Message(), "offboarded")
}

// setAsideOffboarded moves the refused identity and its unsent reports out of
// the way. A new registration then needs only a token and a new name, and a
// restart without one asks the control plane nothing.
func setAsideOffboarded(o agentOptions) error {
	paths := []string{o.keyPath, o.certPath}
	if reports, err := pendingReportsDir(o); err == nil {
		paths = append(paths, reports)
	}
	var errs []error
	for _, path := range paths {
		if path == "" {
			continue
		}
		previous := path + offboardedSuffix
		if _, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
			continue
		}
		errs = append(errs, os.RemoveAll(previous), os.Rename(path, previous))
	}
	return errors.Join(errs...)
}

// waitsAsOffboarded reports whether this agent was offboarded and has been given
// nothing to register again with.
func waitsAsOffboarded(o agentOptions) bool {
	if o.keyPath == "" || o.certPath == "" || agentIdentityFilesExist(o) {
		return false
	}
	if _, err := os.Lstat(o.certPath + offboardedSuffix); err != nil {
		return false
	}
	if o.inlineToken != "" {
		return false
	}
	if o.tokenFile == "" {
		return true
	}
	// The token of the first enrollment may still lie there: only one that was
	// saved after the refused certificate registers again.
	token, err := os.Stat(o.tokenFile)
	if err != nil {
		return true
	}
	refused, err := os.Stat(o.certPath + offboardedSuffix)
	return err == nil && !token.ModTime().After(refused.ModTime())
}

// waitOffboarded says once what happened and what to do, tells the service
// manager that there is nothing to do, and waits to be stopped.
func waitOffboarded(ctx context.Context, stderr io.Writer, o agentOptions) error {
	tokenFile := o.tokenFile
	if tokenFile == "" {
		tokenFile = "the file that --bootstrap-token-file names"
	}
	_, _ = fmt.Fprintf(stderr, "trstctl-agent: this agent (%s) was offboarded, so the control plane accepts nothing from it. It has stopped asking and does nothing on this host. "+
		"To register this host again, add an agent under a new name (the old name stays retired), save its token to %s, set that name as --name and restart the agent. "+
		"To remove the agent, uninstall its package.\n", o.commonName, tokenFile)
	tellServiceManager("STATUS=Offboarded: nothing to do. Register this host again under a new name, or uninstall the agent.")
	<-ctx.Done()
	return nil
}

// tellServiceManager sends one line of state to systemd, which shows it under
// "systemctl status". Elsewhere there is no socket and nothing happens.
func tellServiceManager(state string) {
	socket := os.Getenv("NOTIFY_SOCKET")
	if socket == "" {
		return
	}
	conn, err := net.Dial("unixgram", socket) // #nosec G704 -- the local socket that systemd names for this service (CWE-918)
	if err != nil {
		return
	}
	defer func() { _ = conn.Close() }()
	_, _ = conn.Write([]byte(state))
}
