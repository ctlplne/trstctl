// SPDX-License-Identifier: BUSL-1.1

package relay

import (
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/connector/iis"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/localexec"
)

// Reject ambiguous grants on startup. This profile is owned by the host.
// Neither the control plane nor a guest can add a listener or executable.
func validateIISBindings(profile connector.LocalOpsConfig) error {
	if len(profile.IISBindings) == 0 {
		return nil
	}
	for _, a := range profile.Actions {
		switch strings.TrimSpace(a.LogicalName) {
		case "powershell", "netsh", "iis-create-binding":
			return errors.New("relay: separate IIS bindings from legacy PowerShell and netsh actions")
		}
	}
	seen := make(map[netip.AddrPort]bool)
	for _, g := range profile.IISBindings {
		addr, err := netip.ParseAddrPort(g.Binding)
		if err != nil || addr.Port() == 0 || addr.Addr().Zone() != "" || addr.String() != g.Binding || seen[addr] {
			return errors.New("relay: each IIS binding requires a unique canonical IP address and port")
		}
		seen[addr] = true
		if !localexec.IsAbsolute(g.ImportDir) || filepath.ToSlash(filepath.Clean(g.ImportDir)) != g.ImportDir || filepath.Dir(g.ImportDir) == filepath.Clean(g.ImportDir) || strings.ContainsAny(g.ImportDir, "\x00\r\n") {
			return errors.New("relay: each IIS binding requires an absolute, clean import_dir with forward slashes")
		}
		if !iisProgram(g.PowerShell, "powershell") || !iisProgram(g.Netsh, "netsh") {
			return errors.New("relay: IIS bindings require absolute powershell and netsh executables")
		}
		scoped, err := iisProfile(profile, HostTargetConfig{Binding: g.Binding, ImportDir: g.ImportDir}, nil)
		if err != nil {
			return err
		}
		c := iis.New(g.Binding, iis.WithImportDir(g.ImportDir))
		if err = connector.PreflightLocalOps(scoped, c.Capabilities(), []connector.LocalActionInvocation{{LogicalName: "powershell"}, {LogicalName: "netsh"}, {LogicalName: "iis-create-binding"}}); err != nil {
			return fmt.Errorf("relay: invalid IIS binding: %w", err)
		}
	}
	return nil
}

func iisProgram(path, name string) bool {
	return filepath.IsAbs(path) && strings.TrimSuffix(strings.ToLower(filepath.Base(path)), ".exe") == name
}

// Build an attempt-local command set without mutating the shared profile.
// The preview checks executable and directory permissions only. Deployment
// derives both public identifiers from the validated leaf, never from job text.
func iisProfile(profile connector.LocalOpsConfig, target HostTargetConfig, leaf []byte) (connector.LocalOpsConfig, error) {
	for _, g := range profile.IISBindings {
		if target.Binding != g.Binding || target.ImportDir != g.ImportDir || (target.Store != "" && target.Store != "MY") || target.AppID != "" {
			continue
		}
		fp, thumb := strings.Repeat("0", 64), strings.Repeat("0", 40)
		if leaf != nil {
			info, err := certinfo.Inspect(leaf)
			if err != nil {
				return connector.LocalOpsConfig{}, err
			}
			fp = info.SHA256Fingerprint
			thumb, err = certinfo.Thumbprint(leaf)
			if err != nil {
				return connector.LocalOpsConfig{}, err
			}
		}
		profile.Actions = slices.Concat(profile.Actions, iis.HostActions(g, fp, thumb))
		profile.IISBindings = []connector.IISBinding{g}
		return profile, nil
	}
	return connector.LocalOpsConfig{}, errors.New("relay: this host has no matching IIS binding for that address and import directory with the default app ID and MY store")
}
