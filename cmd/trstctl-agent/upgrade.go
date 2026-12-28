// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/agent/upgradeguard"
	fleet "trstctl.com/trstctl/internal/agentupgrade"
	"trstctl.com/trstctl/internal/buildinfo"
	"trstctl.com/trstctl/internal/netsec"
)

// agentUpgrades is what this process needs to take part in staged rollouts.
type agentUpgrades struct {
	layout upgradeguard.Layout
	// keys is nil when this machine is not ready, and reason says why.
	keys   [][]byte
	reason string
}

// upgradeSetting decides whether this machine can be upgraded. The owner's
// consent is the administrator's file that setup writes, or, for an agent
// started by hand, --self-upgrade.
func upgradeSetting(o agentOptions) agentUpgrades {
	out := agentUpgrades{layout: upgradeguard.DefaultLayout()}
	if o.upgradeDir != "" {
		out.layout = upgradeguard.Layout{Root: o.upgradeDir}
	}
	consent, err := upgradeguard.ReadConsent(orString(o.upgradeConsentFile, upgradeguard.DefaultConsentFile()))
	if err != nil {
		out.reason = "the upgrade consent file cannot be used: " + err.Error()
		return out
	}
	if !consent.Allow && !o.selfUpgrade {
		out.reason = "upgrades are switched off; the machine's owner allows them with: trstctl-agent upgrade-setup --allow"
		return out
	}
	if consent.Allow {
		// On Windows the installer writes only the consent; the service makes
		// the folders, which no other account may write.
		if err := prepareFoldersAtStart(out.layout); err != nil {
			out.reason = "the upgrade folders cannot be made: " + err.Error()
			return out
		}
	}
	if !out.layout.Usable() {
		out.reason = "the upgrade guard is not set up; run: trstctl-agent upgrade-setup --allow"
		return out
	}
	if o.upgradePublisherKeyFile != "" {
		consent.PublisherKeyFile = o.upgradePublisherKeyFile
	}
	out.keys, err = consent.Keys()
	if err != nil {
		out.reason = err.Error()
	}
	return out
}

func orString(value, fallback string) string {
	if value != "" {
		return value
	}
	return fallback
}

// report is the heartbeat's account of this machine's upgrades.
func (u agentUpgrades) report() *transport.UpgradeReport {
	out := &transport.UpgradeReport{Ready: len(u.keys) > 0, Reason: bounded(u.reason, 256)}
	if last, ok := u.layout.LatestResult(); ok {
		out.Last = &transport.UpgradeOutcome{Status: last.Status, CampaignID: last.CampaignID, Round: last.Round,
			Version: last.Version, Reason: bounded(last.Reason, 256)}
	}
	return out
}

func bounded(s string, n int) string {
	if len(s) > n {
		return strings.ToValidUTF8(s[:n], "")
	}
	return s
}

// heartbeatAccepted leaves the note that the upgrade guard waits for.
func (u agentUpgrades) heartbeatAccepted(interval time.Duration) {
	if len(u.keys) == 0 {
		return
	}
	if err := u.layout.RecordHeartbeat(buildinfo.Version(), os.Getpid(), interval, time.Now()); err != nil {
		fmt.Fprintln(os.Stderr, "trstctl-agent: upgrade health note:", err)
	}
}

// executor is the claim loop's upgrade executor, nil when not ready.
func (u agentUpgrades) executor(o agentOptions) *relay.SelfUpgrade {
	if len(u.keys) == 0 {
		return nil
	}
	su := &relay.SelfUpgrade{
		Guard: u.layout, CurrentVersion: buildinfo.Version(), PublisherKeys: u.keys,
		ControlPlane: o.serverAddr, ControlPlaneURL: o.enrollURL,
		// Private ranges allowed: this agent lives inside the customer network
		// and an air-gapped estate's artifact mirror is RFC1918 by
		// construction. The signature is checked before anything is fetched.
		Client: netsec.SafeClientWithOptions(5*time.Minute, netsec.SafeClientOptions{AllowPrivateCIDRs: rfc1918AndULA()}),
		Start:  func() error { return startGuard(u.layout, o) },
	}
	if o.enrollURL != "" {
		if client, err := releaseClient(o); err == nil {
			su.ControlPlaneClient = client
		} else {
			fmt.Fprintln(os.Stderr, "trstctl-agent: official builds are fetched as published:", err)
		}
	}
	return su
}

// releaseClient reaches the control plane the way enrollment does.
func releaseClient(o agentOptions) (*http.Client, error) {
	caFile := orString(o.enrollCA, o.caBundle)
	caPEM, err := os.ReadFile(caFile) // #nosec G304 -- operator-configured trust bundle (CWE-22)
	if err != nil {
		return nil, err
	}
	client, err := enrollmentHTTPClientFromFile(caFile, caPEM)
	if err != nil {
		return nil, err
	}
	client.Timeout = 10 * time.Minute
	return client, nil
}

// upgradeGuardCommand is the guard: `trstctl-agent upgrade-guard`. A service
// manager, or the agent itself where there is none, runs it from the build that
// was working before.
func upgradeGuardCommand(ctx context.Context, args []string, out io.Writer) error {
	flags := flag.NewFlagSet("upgrade-guard", flag.ContinueOnError)
	root := flags.String("upgrade-dir", "", "folder of the upgrade guard (default: the platform's)")
	consentFile := flags.String("consent-file", "", "the owner's consent file (default: the platform's)")
	binary := flags.String("binary", defaultAgentBinary(), "the agent program that the service starts")
	restart := flags.String("restart-command", "", "command that restarts the agent, split on spaces (default: the service manager's)")
	window := flags.Duration("health-window", 0, "how long a new build has to become healthy (default 3m)")
	settle := flags.Duration("health-settle", 0, "how long it must then stay healthy (default 1m)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	layout := upgradeguard.DefaultLayout()
	if *root != "" {
		layout = upgradeguard.Layout{Root: *root}
	}
	out = guardOutput(layout, out)
	consent, err := upgradeguard.ReadConsent(orString(*consentFile, upgradeguard.DefaultConsentFile()))
	if err != nil {
		return err
	}
	command := strings.Fields(*restart)
	guard := &upgradeguard.Guard{
		Layout: layout, Binary: *binary, Consent: consent, Window: *window, Settle: *settle,
		Version: programVersion,
		Restart: func(ctx context.Context) error {
			if len(command) == 0 {
				return restartService(ctx)
			}
			return runCommand(ctx, command...)
		},
		Reachable: func(ctx context.Context, address string) bool {
			dialer := net.Dialer{Timeout: 10 * time.Second}
			conn, err := dialer.DialContext(ctx, "tcp", address)
			if err != nil {
				return false
			}
			_ = conn.Close()
			return true
		},
		Logf: func(format string, a ...any) {
			_, _ = fmt.Fprintf(out, "trstctl-agent upgrade-guard: "+format+"\n", a...)
		},
	}
	guard.Notify = guardNotify()
	err = guard.Run(ctx)
	if err == nil {
		guardFinished(ctx)
		return nil
	}
	// The guard's process has no console on Windows: the reason goes where an
	// operator looks.
	guard.Logf("failed: %v", err)
	if guard.Notify != nil {
		guard.Notify(upgradeguard.Notice{Status: "failed", Reason: err.Error()})
	}
	return err
}

func runCommand(ctx context.Context, argv ...string) error {
	output, err := exec.CommandContext(ctx, argv[0], argv[1:]...).CombinedOutput() // #nosec G204 -- fixed service manager commands, or the administrator's --restart-command (CWE-78)
	if err != nil {
		return fmt.Errorf("%s: %w: %s", argv[0], err, bounded(string(output), 512))
	}
	return nil
}

// programVersion asks a program which release it is: the installed one, or a
// build whose publisher signature the guard has checked, never a staged one.
func programVersion(ctx context.Context, path string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	output, err := exec.CommandContext(ctx, path, "--version").Output() // #nosec G204 -- the installed or signature-checked agent program (CWE-78)
	if err != nil {
		return "", err
	}
	// "trstctl-agent <version> (commit …, built …)"
	fields := strings.Fields(string(output))
	if len(fields) < 2 {
		return "", errors.New("unreadable version answer")
	}
	return fields[1], nil
}

// upgradeSetupCommand is `trstctl-agent upgrade-setup`: the machine owner's
// consent, given at installation or later, and what the guard needs.
func upgradeSetupCommand(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("upgrade-setup", flag.ContinueOnError)
	allow := flags.Bool("allow", false, "allow signed releases to replace this agent")
	off := flags.Bool("off", false, "stop allowing upgrades")
	key := flags.String("key", "", "public key (PEM) of another publisher than the official one, for builds that you make yourself")
	root := flags.String("upgrade-dir", "", "folder of the upgrade guard (default: the platform's)")
	consentFile := flags.String("consent-file", "", "where the consent is written (default: the platform's)")
	account := flags.String("agent-user", "", "account that the agent runs as, which owns the inbox")
	noService := flags.Bool("no-service", false, "write the consent and folders only; do not touch the service manager")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *allow == *off {
		return errors.New("upgrade-setup: say --allow or --off")
	}
	layout := upgradeguard.DefaultLayout()
	if *root != "" {
		layout = upgradeguard.Layout{Root: *root}
	}
	if *key != "" {
		// The guard runs in another folder than this command.
		absolute, err := filepath.Abs(*key)
		if err != nil {
			return fmt.Errorf("upgrade-setup: %w", err)
		}
		*key = absolute
	}
	consent := upgradeguard.Consent{Allow: *allow, PublisherKeyFile: *key}
	if *allow {
		if _, err := consent.Keys(); err != nil {
			return fmt.Errorf("upgrade-setup: %w", err)
		}
		// The service reads this key as another account than this one.
		if err := consent.CheckKeyForService(); err != nil {
			return fmt.Errorf("upgrade-setup: %w", err)
		}
		if err := prepareUpgradeFolders(layout, *account); err != nil {
			return fmt.Errorf("upgrade-setup: %w", err)
		}
	}
	if err := consent.Write(orString(*consentFile, upgradeguard.DefaultConsentFile())); err != nil {
		return fmt.Errorf("upgrade-setup: %w", err)
	}
	if *consentFile == "" {
		if err := rememberConsent(*allow); err != nil {
			return fmt.Errorf("upgrade-setup: %w", err)
		}
	}
	if !*noService {
		if err := switchGuardService(context.Background(), *allow); err != nil {
			return fmt.Errorf("upgrade-setup: %w", err)
		}
	}
	if *allow {
		keys, _ := consent.Keys()
		_, _ = fmt.Fprintf(out, "Upgrades are allowed. A signed release from publisher key %s may replace this agent.\n",
			fleet.PublisherKeyFingerprint(keys[0])[:16])
	} else {
		_, _ = fmt.Fprintln(out, "Upgrades are switched off. The agent stays on its release.")
	}
	return nil
}

// upgradeKeysCommand is `trstctl-agent upgrade-keys`: which release publishers
// this build trusts, by the SHA-256 of their public keys.
func upgradeKeysCommand(out io.Writer) {
	for _, key := range fleet.OfficialPublisherKeys() {
		_, _ = fmt.Fprintln(out, fleet.PublisherKeyFingerprint(key))
	}
}
