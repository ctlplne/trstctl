// SPDX-License-Identifier: BUSL-1.1

//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"trstctl.com/trstctl/internal/agent/servicelog"
	"trstctl.com/trstctl/internal/agent/upgradeguard"
	"trstctl.com/trstctl/internal/agent/winservice"
	"trstctl.com/trstctl/internal/crypto/secretfile"
)

// guardTask finishes an upgrade that the machine was switched off in the middle
// of: Windows has no unit that watches a file.
const guardTask = "trstctl-agent-upgrade"

func defaultAgentBinary() string {
	exe, err := os.Executable()
	if err != nil {
		return filepath.Join(os.Getenv("ProgramFiles"), "trstctl", "trstctl-agent.exe")
	}
	return exe
}

// startGuard starts a copy of this build as its own process, which outlives the
// service's restart, and registers it to run again at boot.
func startGuard(layout upgradeguard.Layout, o agentOptions) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	copyPath := filepath.Join(layout.State(), "launcher.exe")
	if err := copyExecutable(exe, copyPath); err != nil {
		return err
	}
	args := []string{"upgrade-guard", "--upgrade-dir", layout.Root, "--binary", exe}
	if o.upgradeConsentFile != "" {
		args = append(args, "--consent-file", o.upgradeConsentFile)
	}
	command := `"` + copyPath + `"`
	for _, a := range args {
		command += ` "` + a + `"`
	}
	if err := runCommand(context.Background(), "schtasks.exe", "/Create", "/TN", guardTask, "/SC", "ONSTART", "/RU", "SYSTEM", "/TR", command, "/F"); err != nil {
		return err
	}
	cmd := exec.Command(copyPath, args...) // #nosec G204 -- a copy of this program with fixed arguments (CWE-78)
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.DETACHED_PROCESS | windows.CREATE_NEW_PROCESS_GROUP}
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}

func copyExecutable(src, dst string) error {
	in, err := os.Open(src) // #nosec G304 -- this program (CWE-22)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	out, err := os.Create(dst) // #nosec G304 -- fixed name under the guard's folder (CWE-22)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

func restartService(ctx context.Context) error {
	// Stopping a stopped service, or one that just crashed, is not an error here.
	_ = runCommand(ctx, "sc.exe", "stop", winservice.DefaultServiceName)
	var err error
	for range 60 {
		if err = runCommand(ctx, "sc.exe", "start", winservice.DefaultServiceName); err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
	return err
}

// prepareUpgradeFolders makes the guard's folders, which only Local System and
// Administrators may write. The service runs as Local System, so a folder that
// an administrator's setup just made is handed to Administrators: owned by the
// administrator's own account, the service would refuse it.
func prepareUpgradeFolders(layout upgradeguard.Layout, _ string) error {
	for _, dir := range []string{layout.Root, layout.Inbox(), layout.Outbox(), layout.State()} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
		if err := secretfile.GiveToAdministrators(dir); err != nil {
			return err
		}
		if err := secretfile.SecurePrivateDirectory(dir); err != nil {
			return err
		}
	}
	// The platform's folder above them also holds the consent and the log.
	if layout == upgradeguard.DefaultLayout() {
		return secretfile.GiveToAdministrators(filepath.Dir(layout.Root))
	}
	return nil
}

// installerKey is where the Windows installer remembers its settings.
const installerKey = `Software\trstctl\agent`

// rememberConsent tells the installer what the owner said last. Without this it
// would write the consent of an earlier installation again at the next repair
// or update. A machine that the installer did not set up has no such key.
func rememberConsent(allow bool) error {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, installerKey, registry.SET_VALUE|registry.WOW64_64KEY)
	if errors.Is(err, registry.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("tell the installer about the consent: %w", err)
	}
	defer func() { _ = key.Close() }()
	value := "0"
	if allow {
		value = "1"
	}
	if err := key.SetStringValue("AllowUpgrades", value); err != nil {
		return fmt.Errorf("tell the installer about the consent: %w", err)
	}
	return nil
}

// guardNotify writes what the guard does to the Windows event log.
func guardNotify() func(upgradeguard.Notice) {
	_ = servicelog.RegisterSource()
	return func(n upgradeguard.Notice) {
		servicelog.Report(servicelog.Upgrade(n.Status, n.From, n.To, n.Reason))
	}
}

func prepareFoldersAtStart(layout upgradeguard.Layout) error {
	return prepareUpgradeFolders(layout, "")
}

// guardOutput is where the guard writes what it does. Its process has no
// console, so it keeps a file beside its journal.
func guardOutput(layout upgradeguard.Layout, fallback io.Writer) io.Writer {
	if err := os.MkdirAll(layout.State(), 0o700); err != nil {
		return fallback
	}
	f, err := os.OpenFile(filepath.Join(layout.State(), "guard.log"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600) // #nosec G304 -- fixed name under the guard's folder (CWE-22)
	if err != nil {
		return fallback
	}
	return f // closed when the guard's process ends
}

func guardFinished(ctx context.Context) {
	_ = runCommand(ctx, "schtasks.exe", "/Delete", "/TN", guardTask, "/F")
}

func switchGuardService(context.Context, bool) error { return nil }
