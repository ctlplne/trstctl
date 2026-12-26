// SPDX-License-Identifier: BUSL-1.1

package connector

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/pluginhost"
)

func TestLocalActivationInterrupted(t *testing.T) {
	for _, scenario := range []string{"second-write", "cancel", "edit-before-publish", "partial-publish", "intervening-edit"} {
		t.Run(scenario, func(t *testing.T) {
			dir := t.TempDir()
			raw, err := NewLocalOps(LocalOpsConfig{AllowedRoots: []string{dir}})
			if err != nil {
				t.Fatal(err)
			}
			host := raw.(*localOps)
			a := &localActivation{localOps: host}
			cert, key := filepath.Join(dir, "cert"), filepath.Join(dir, "key")
			if err := host.WriteFile(cert, []byte("old")); err != nil {
				t.Fatal(err)
			}
			if err := a.WriteFile(cert, []byte("new")); err != nil {
				t.Fatal(err)
			}
			other := &localActivation{localOps: host}
			if err := other.WriteFile(cert, []byte("overlap")); err == nil {
				t.Fatal("second deployment claimed the same file")
			}
			ctx := context.Background()
			want := "old"
			switch scenario {
			case "second-write":
				if err := a.WriteFile(filepath.Join(t.TempDir(), "key"), nil); !errors.Is(err, ErrLocalPathRefused) {
					t.Fatalf("expected second write to be refused: %v", err)
				}
			case "cancel":
				cancelled, cancel := context.WithCancel(ctx)
				cancel()
				if err := a.ExecContext(cancelled, "validate", nil); !errors.Is(err, context.Canceled) {
					t.Fatalf("expected cancellation: %v", err)
				}
			case "partial-publish":
				if err := a.WriteFile(key, []byte("fixture")); err != nil {
					t.Fatal(err)
				}
				// The host stopped between the two renames.
				first := a.files[0]
				if err := first.root.Rename(first.staged, first.rel); err != nil {
					t.Fatal(err)
				}
				first.staged, first.installed = "", true
			case "edit-before-publish":
				if err := a.WriteFile(key, []byte("fixture")); err != nil {
					t.Fatal(err)
				}
				if err := host.WriteFile(key, []byte("operator")); err != nil {
					t.Fatal(err)
				}
				if err := a.ExecContext(ctx, "validate", nil); err == nil || a.files[0].installed || a.files[1].installed {
					t.Fatalf("an operator's edit of one file must keep the whole set out: %v", err)
				}
				if got, err := host.ReadFile(key); err != nil || !bytes.Equal(got, []byte("operator")) {
					t.Fatal("overwrote an operator's new file")
				}
			case "intervening-edit":
				if err := a.ExecContext(ctx, "unconfigured", nil); err == nil || !a.published {
					t.Fatalf("expected command refusal after install: %v", err)
				}
				want = "operator"
				if err := host.WriteFile(cert, []byte(want)); err != nil {
					t.Fatal(err)
				}
			}
			if err := a.finish(false); (err != nil) != (scenario == "intervening-edit") {
				t.Fatalf("unexpected recovery result: %v", err)
			}
			if got, err := host.ReadFile(cert); err != nil || !bytes.Equal(got, []byte(want)) {
				t.Fatal("wrong certificate after recovery")
			}
			backups, err := filepath.Glob(filepath.Join(dir, ".trstctl-previous-*"))
			if err != nil || (len(backups) != 0) != (scenario == "intervening-edit") {
				t.Fatalf("unexpected retained recovery files: %v %v", backups, err)
			}
			if len(backups) > 0 {
				if got, err := host.ReadFile(backups[0]); err != nil || !bytes.Equal(got, []byte("old")) {
					t.Fatal("lost the predecessor during a recovery conflict")
				}
			}
			if err := other.WriteFile(cert, []byte("retry")); err != nil {
				t.Fatalf("retry still blocked: %v", err)
			}
			if err := other.finish(false); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestLocalOpsExecutesOnlyExactOperatorProfile(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	ops, err := NewLocalOps(LocalOpsConfig{
		AllowedRoots: []string{root},
		Actions: []LocalAction{{
			LogicalName: "reload",
			LogicalArgs: []string{"--exact"},
			Command:     executable,
			Args:        []string{"-test.run=^TestLocalOpsCommandHelper$", "-test.count=1"},
			Timeout:     5 * time.Second,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	executor, ok := ops.(ContextExecutor)
	if !ok {
		t.Fatal("local ops does not expose cancellation-aware execution")
	}
	if err := executor.ExecContext(context.Background(), "reload", []string{"--wrong"}); err == nil || !strings.Contains(err.Error(), "does not match operator profile") {
		t.Fatalf("mismatched logical argv error = %v", err)
	}
	if err := executor.ExecContext(context.Background(), "unknown", nil); err == nil || !strings.Contains(err.Error(), "not operator-approved") {
		t.Fatalf("unknown action error = %v", err)
	}
	if err := executor.ExecContext(context.Background(), "reload", []string{"--exact"}); err != nil {
		t.Fatalf("exact operator profile: %v", err)
	}
}

func TestReadLocalFileUsesHostAllowlistAndRefusesSymlink(t *testing.T) {
	root, outside := t.TempDir(), t.TempDir()
	insidePath := filepath.Join(root, "cert.pem")
	outsidePath := filepath.Join(outside, "key.pem")
	if err := os.WriteFile(insidePath, []byte("allowed"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(outsidePath, []byte("forbidden"), 0o600); err != nil {
		t.Fatal(err)
	}
	profile := LocalOpsConfig{AllowedRoots: []string{root}}
	read, err := ReadLocalFile(profile, insidePath)
	if err != nil || string(read) != "allowed" {
		t.Fatalf("allowed read = %q, %v", read, err)
	}
	if _, err := ReadLocalFile(profile, outsidePath); err == nil {
		t.Fatal("read outside operator root")
	}
	link := filepath.Join(root, "link.pem")
	if err := os.Symlink(outsidePath, link); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadLocalFile(profile, link); err == nil {
		t.Fatal("read through symlink")
	}
}

func TestLocalOpsContainmentNeedsExplicitEmptyLogicalArgs(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	config := LocalOpsConfig{
		AllowedRoots: []string{t.TempDir()},
		Actions: []LocalAction{{
			LogicalName: "stop-target", LogicalArgs: []string{}, Command: executable,
			Args: []string{"-test.run=^TestLocalOpsCommandHelper$", "-test.count=1"},
		}},
		Containments: []LocalContainment{{
			TargetID: "11111111-1111-4111-8111-111111111111",
			Address:  "127.0.0.1:18443", Action: "stop-target",
		}},
	}
	if _, err := NewLocalOps(config); err != nil {
		t.Fatalf("explicitly argument-free stop action rejected: %v", err)
	}
	config.Actions[0].LogicalArgs = nil
	if _, err := NewLocalOps(config); err == nil || !strings.Contains(err.Error(), "argument-free") {
		t.Fatalf("unrestricted action accepted for containment: %v", err)
	}
	config.Actions[0].LogicalArgs = []string{}
	config.Containments[0].Address = "127.0.0.1:not-a-port"
	if _, err := NewLocalOps(config); err == nil {
		t.Fatalf("non-numeric containment port accepted: %v", err)
	}
	config.Containments[0].Address = "127.0.0.1:18443"
	config.Containments[0].TargetID = "not-a-target-id"
	if _, err := NewLocalOps(config); err == nil {
		t.Fatalf("non-UUID target binding accepted: %v", err)
	}
	config.Containments[0].TargetID = "11111111-1111-4111-8111-111111111111"
	config.Containments = append(config.Containments, LocalContainment{
		TargetID: "22222222-2222-4222-8222-222222222222",
		Address:  "127.0.0.1:18443", Action: "stop-target",
	})
	if _, err := NewLocalOps(config); err == nil {
		t.Fatalf("shared listener and stop action accepted across targets: %v", err)
	}
}

func TestLocalOpsRejectsShellAndSymlinkExecutables(t *testing.T) {
	root := t.TempDir()
	shell := "/bin/sh"
	if runtime.GOOS == "windows" {
		t.Skip("local connector actions require Unix filesystem semantics")
	}
	if _, err := os.Stat(shell); err != nil {
		t.Fatalf("stat %s: %v", shell, err)
	}
	if _, err := NewLocalOps(LocalOpsConfig{
		AllowedRoots: []string{root},
		Actions:      []LocalAction{{LogicalName: "reload", Command: shell}},
	}); err == nil || !strings.Contains(err.Error(), "unpinned shell interpreter") {
		t.Fatalf("shell action error = %v", err)
	}

	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	symlink := filepath.Join(root, "reload-command")
	if err := os.Symlink(executable, symlink); err != nil {
		t.Fatal(err)
	}
	if _, err := NewLocalOps(LocalOpsConfig{
		AllowedRoots: []string{root},
		Actions:      []LocalAction{{LogicalName: "reload", Command: symlink}},
	}); err == nil || !strings.Contains(err.Error(), "is a symbolic link") {
		t.Fatalf("symlink action error = %v", err)
	}
}

func TestLocalOpsPowerShellRequiresFullyPinnedOperatorArgv(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("local connector action fixture uses Unix executable modes")
	}
	root := t.TempDir()
	pwsh := filepath.Join(root, "pwsh")
	if err := os.WriteFile(pwsh, []byte("fixture"), 0o700); err != nil { // #nosec G306 -- fixture file in a test tempdir; the mode is part of the fixture (CWE-276)
		t.Fatal(err)
	}
	if _, err := NewLocalOps(LocalOpsConfig{
		AllowedRoots: []string{root},
		Actions:      []LocalAction{{LogicalName: "powershell", Command: pwsh, PassArgs: true}},
	}); err == nil || !strings.Contains(err.Error(), "unpinned shell interpreter") {
		t.Fatalf("forwarded PowerShell argv error = %v", err)
	}
	if _, err := NewLocalOps(LocalOpsConfig{
		AllowedRoots: []string{root},
		Actions: []LocalAction{{
			LogicalName: "powershell",
			LogicalArgs: []string{"-NoProfile", "-NonInteractive", "-Command", "Import-PfxCertificate -FilePath C:\\fixed\\identity.pfx"},
			Command:     pwsh,
			Args:        []string{"-NoProfile", "-NonInteractive", "-Command", "Import-PfxCertificate -FilePath C:\\fixed\\identity.pfx"},
		}},
	}); err != nil {
		t.Fatalf("fully pinned PowerShell profile: %v", err)
	}
}

func TestPreflightLocalOpsChecksPathsAndCommandsWithoutEffects(t *testing.T) {
	root := t.TempDir()
	targetDir := filepath.Join(root, "tls")
	if err := os.Mkdir(targetDir, 0o700); err != nil {
		t.Fatal(err)
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	profile := LocalOpsConfig{
		AllowedRoots: []string{root},
		Actions: []LocalAction{{
			LogicalName: "apachectl", LogicalArgs: []string{"configtest"}, Command: executable,
		}},
	}
	grant := pluginhost.NewGrant(pluginhost.CapFSWrite, CapExec).
		WithPathPrefix(pluginhost.CapFSWrite, targetDir)
	if err := PreflightLocalOps(profile, grant, []LocalActionInvocation{{
		LogicalName: "apachectl", LogicalArgs: []string{"configtest"}, ArgsKnown: true,
	}}); err != nil {
		t.Fatalf("safe local preflight: %v", err)
	}
	if _, err := os.Stat(filepath.Join(targetDir, ".trstctl-preflight")); !os.IsNotExist(err) {
		t.Fatalf("preflight created its synthetic path: %v", err)
	}

	outside := t.TempDir()
	outsideGrant := pluginhost.NewGrant(pluginhost.CapFSWrite).
		WithPathPrefix(pluginhost.CapFSWrite, outside)
	if err := PreflightLocalOps(profile, outsideGrant, nil); err == nil || !strings.Contains(err.Error(), "outside operator-approved roots") {
		t.Fatalf("outside path preflight error = %v", err)
	}
	if err := PreflightLocalOps(profile, grant, []LocalActionInvocation{{
		LogicalName: "apachectl", LogicalArgs: []string{"graceful"}, ArgsKnown: true,
	}}); err == nil || !strings.Contains(err.Error(), "does not match operator profile") {
		t.Fatalf("mismatched action preflight error = %v", err)
	}
}

func TestLocalOpsCommandHelper(t *testing.T) {}

// A package manager often installs a program behind a symbolic link. The
// profile still refuses the link, and the refusal names the program it points
// to so the operator can check it and pin that path.
func TestLocalActionSymlinkRefusalNamesTheResolvedProgram(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symbolic links need extra privileges on Windows")
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "nginx")
	if err := os.Symlink(executable, link); err != nil {
		t.Fatal(err)
	}
	resolved, err := filepath.EvalSymlinks(executable)
	if err != nil {
		t.Fatal(err)
	}
	_, err = NewLocalOps(LocalOpsConfig{AllowedRoots: []string{t.TempDir()}, Actions: []LocalAction{{LogicalName: "nginx", Command: link, PassArgs: true}}})
	if err == nil || !strings.Contains(err.Error(), "symbolic link to") || !strings.Contains(err.Error(), resolved) {
		t.Fatalf("symlink refusal = %v, want it to name %s", err, resolved)
	}
	if _, err := NewLocalOps(LocalOpsConfig{AllowedRoots: []string{t.TempDir()}, Actions: []LocalAction{{LogicalName: "nginx", Command: resolved, PassArgs: true}}}); err != nil {
		t.Fatalf("pinning the resolved program: %v", err)
	}
	if _, err := NewLocalOps(LocalOpsConfig{AllowedRoots: []string{t.TempDir()}, Actions: []LocalAction{{LogicalName: "nginx", Command: filepath.Join(t.TempDir(), "missing")}}}); err == nil || !strings.Contains(err.Error(), "cannot be read") {
		t.Fatalf("missing program refusal = %v", err)
	}
}
