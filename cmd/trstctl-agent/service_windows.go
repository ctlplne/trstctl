// SPDX-License-Identifier: BUSL-1.1

//go:build windows

package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime/debug"
	"time"

	"trstctl.com/trstctl/internal/agent/servicelog"
	"trstctl.com/trstctl/internal/agent/winservice"
	"trstctl.com/trstctl/internal/buildinfo"
	"trstctl.com/trstctl/internal/crypto/secretfile"
)

// serviceLogging is what a process that the Service Control Manager started
// writes to, since it has no standard output.
var serviceLogging struct {
	capture *servicelog.Capture
	file    *servicelog.File
	path    string
}

// beginServiceLog runs before anything else in main, so that a command line or
// a file that the service cannot use is named too.
func beginServiceLog(args []string) {
	if !runsAsService(args) {
		return
	}
	// Registering needs rights that Local System has; --service install and the
	// installer register it for another account.
	_ = servicelog.RegisterSource()
	dst := io.Discard
	file, openErr := servicelog.Open(argumentValue(args, "key", "agent.key"))
	if openErr == nil {
		dst, serviceLogging.file, serviceLogging.path = file, file, file.Path()
	}
	capture, err := servicelog.Redirect(dst, time.Now)
	if err != nil {
		servicelog.Report(servicelog.Failed("the log could not be started: "+err.Error(), ""))
		return
	}
	serviceLogging.capture = capture
	if openErr != nil {
		servicelog.Report(servicelog.Failed("no log file could be opened: "+openErr.Error(), ""))
		return
	}
	// A crash is written past the streams, to a file of its own.
	crash := filepath.Join(filepath.Dir(serviceLogging.path), "agent-crash.log")
	flags := os.O_CREATE | os.O_WRONLY | os.O_APPEND
	if info, err := os.Lstat(crash); err == nil && info.Size() > 1<<20 {
		flags |= os.O_TRUNC
	}
	if f, err := os.OpenFile(crash, flags, 0o600); err == nil { // #nosec G304 -- fixed name in the agent's own log folder (CWE-22)
		_ = debug.SetCrashOutput(f, debug.CrashOptions{})
		_ = f.Close() // SetCrashOutput keeps its own handle
	}
}

// endServiceLog writes what is still under way. An end with an error goes to
// the event log with its reason.
func endServiceLog(code int) {
	capture := serviceLogging.capture
	if capture == nil {
		return
	}
	serviceLogging.capture = nil
	capture.Close()
	if code != 0 {
		servicelog.Report(servicelog.Failed(capture.LastLine(), serviceLogging.path))
	}
	if serviceLogging.file != nil {
		_ = serviceLogging.file.Close()
	}
}

// givenFlags are the flags of this command line, as name and value.
func givenFlags() [][2]string {
	var out [][2]string
	flag.Visit(func(f *flag.Flag) { out = append(out, [2]string{f.Name, f.Value.String()}) })
	return out
}

// handleService implements the --service control verbs on Windows: install and
// uninstall register/remove the agent with the Service Control Manager, and run
// executes the agent loop under the SCM.
func handleService(action string, o agentOptions) error {
	switch action {
	case "run":
		err := winservice.Run(winservice.DefaultServiceName, func(ctx context.Context) error {
			started := servicelog.Started(buildinfo.Version(), o.serverAddr, serviceLogging.path)
			fmt.Println("trstctl-agent:", started.Text)
			servicelog.Report(started)
			if err := claimServiceStateDir(o.keyPath); err != nil {
				return err
			}
			return runAgent(ctx, o)
		})
		if err == nil {
			fmt.Println("trstctl-agent: stopped")
			servicelog.Report(servicelog.Stopped())
		}
		return err
	case "install":
		if o.inlineToken != "" {
			return fmt.Errorf("inline bootstrap tokens are not persisted for Windows services; use --bootstrap-token-file")
		}
		exe, err := os.Executable()
		if err != nil {
			return fmt.Errorf("locate executable: %w", err)
		}
		spec, err := winservice.BuildSpec(winservice.Config{
			ExePath:   exe,
			Arguments: withGivenFlags(serviceArguments(o), givenFlags()),
		})
		if err != nil {
			return err
		}
		if err := winservice.Install(spec); err != nil {
			return err
		}
		if err := servicelog.RegisterSource(); err != nil {
			fmt.Fprintln(os.Stderr, "trstctl-agent: the event source could not be registered:", err)
		}
		fmt.Printf("trstctl-agent: installed service %q (auto-start)\n", spec.Name)
		return nil
	case "uninstall":
		if err := winservice.Uninstall(winservice.DefaultServiceName); err != nil {
			return err
		}
		if err := servicelog.UnregisterSource(); err != nil {
			fmt.Fprintln(os.Stderr, "trstctl-agent: the event source could not be removed:", err)
		}
		fmt.Printf("trstctl-agent: removed service %q; its log stays\n", winservice.DefaultServiceName)
		return nil
	default:
		return fmt.Errorf("unknown --service action %q (want install | uninstall | run)", action)
	}
}

// claimServiceStateDir makes the directory that holds the service's identity
// key private to this account, Local System and Administrators before anything
// is read from it. It refuses a directory another account created first: that
// account would still own it and could reopen it at any time.
func claimServiceStateDir(keyPath string) error {
	dir, err := filepath.Abs(filepath.Dir(keyPath))
	if err != nil {
		return fmt.Errorf("resolve agent state directory: %w", err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create agent state directory: %w", err)
	}
	if err := secretfile.SecurePrivateDirectory(dir); err != nil {
		return fmt.Errorf("agent state directory %s: %w", dir, err)
	}
	return nil
}
