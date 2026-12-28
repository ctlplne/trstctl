// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package main

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"os/user"
	"runtime"
	"strconv"

	"trstctl.com/trstctl/internal/agent/upgradeguard"
)

const (
	linuxAgentUnit   = "trstctl-agent.service"
	darwinAgentLabel = "system/io.trstctl.agent"
	darwinGuardPlist = "/Library/LaunchDaemons/io.trstctl.agent.upgrade.plist"
)

func defaultAgentBinary() string {
	if runtime.GOOS == "darwin" {
		return "/usr/local/bin/trstctl-agent"
	}
	return "/usr/bin/trstctl-agent"
}

// startGuard does nothing here: systemd and launchd watch for the request, so
// that the guard never lives inside the agent's own service.
func startGuard(upgradeguard.Layout, agentOptions) error { return nil }

func restartService(ctx context.Context) error {
	if runtime.GOOS == "darwin" {
		return runCommand(ctx, "/bin/launchctl", "kickstart", "-k", darwinAgentLabel)
	}
	// A build that exited again and again has used up the unit's start limit.
	_ = runCommand(ctx, "systemctl", "reset-failed", linuxAgentUnit)
	return runCommand(ctx, "systemctl", "restart", linuxAgentUnit)
}

// prepareUpgradeFolders makes the guard's folders. Only the inbox belongs to
// the agent's account.
func prepareUpgradeFolders(layout upgradeguard.Layout, account string) error {
	for dir, mode := range map[string]os.FileMode{layout.Root: 0o755, layout.Inbox(): 0o700, layout.Outbox(): 0o755, layout.State(): 0o700} {
		if err := os.MkdirAll(dir, mode); err != nil {
			return err
		}
		if err := os.Chmod(dir, mode); err != nil {
			return err
		}
	}
	if account == "" && runtime.GOOS == "linux" && os.Geteuid() == 0 {
		account = "trstctl-agent"
	}
	if account == "" {
		return nil
	}
	found, err := user.Lookup(account)
	if err != nil {
		return err
	}
	uid, err := strconv.Atoi(found.Uid)
	if err != nil {
		return err
	}
	gid, err := strconv.Atoi(found.Gid)
	if err != nil {
		return err
	}
	return os.Chown(layout.Inbox(), uid, gid)
}

// rememberConsent has nothing to keep here: the packages keep no copy of the
// consent beside its file.
func rememberConsent(bool) error { return nil }

// guardNotify is nil: the guard's lines are in the journal or the log already.
func guardNotify() func(upgradeguard.Notice) { return nil }

// prepareFoldersAtStart does nothing: setup, run as root, makes the folders.
func prepareFoldersAtStart(upgradeguard.Layout) error { return nil }

// guardOutput is the service manager's log: the journal, or the file that the
// launchd job names.
func guardOutput(_ upgradeguard.Layout, fallback io.Writer) io.Writer { return fallback }

func guardFinished(context.Context) {}

// switchGuardService turns the guard's triggers on or off, and restarts the
// agent so that it reads the new consent.
func switchGuardService(ctx context.Context, on bool) error {
	if runtime.GOOS == "darwin" {
		if _, err := os.Stat(darwinGuardPlist); errors.Is(err, fs.ErrNotExist) {
			return errors.New("the upgrade guard is not installed; install the agent package, or use --no-service")
		}
		_ = runCommand(ctx, "/bin/launchctl", "bootout", "system/io.trstctl.agent.upgrade")
		if on {
			if err := runCommand(ctx, "/bin/launchctl", "bootstrap", "system", darwinGuardPlist); err != nil {
				return err
			}
		}
		// Not loaded yet on a fresh installation.
		_ = runCommand(ctx, "/bin/launchctl", "kickstart", "-k", darwinAgentLabel)
		return nil
	}
	if _, err := os.Stat("/run/systemd/system"); errors.Is(err, fs.ErrNotExist) {
		// An image build or a chroot: enable for the first boot.
		action := "disable"
		if on {
			action = "enable"
		}
		return runCommand(ctx, "systemctl", action, "trstctl-agent-upgrade.path", "trstctl-agent-upgrade.service")
	}
	if on {
		if err := runCommand(ctx, "systemctl", "enable", "--now", "trstctl-agent-upgrade.path"); err != nil {
			return err
		}
		if err := runCommand(ctx, "systemctl", "enable", "trstctl-agent-upgrade.service"); err != nil {
			return err
		}
	} else if err := runCommand(ctx, "systemctl", "disable", "--now", "trstctl-agent-upgrade.path", "trstctl-agent-upgrade.service"); err != nil {
		return err
	}
	return runCommand(ctx, "systemctl", "try-restart", linuxAgentUnit)
}
