// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"slices"
	"strings"

	"trstctl.com/trstctl/internal/connector"
)

// serviceArguments are the flags the Windows service is launched with so that,
// when the SCM starts it, it reproduces this configuration and runs the loop.
func serviceArguments(o agentOptions) []string {
	args := []string{
		"--service=run",
		"--enroll-url", o.enrollURL,
		"--ca-bundle", o.caBundle,
		"--server", o.serverAddr,
		"--name", o.commonName,
		"--key", o.keyPath,
		"--cert", o.certPath,
		"--rotate-every", o.rotateEvery.String(),
	}
	if o.enrollCA != "" {
		args = append(args, "--enroll-ca-bundle", o.enrollCA)
	}
	if o.tokenFile != "" {
		args = append(args, "--bootstrap-token-file", o.tokenFile)
	}
	if o.allowInsecureLoopbackEnrollment {
		args = append(args, "--allow-insecure-loopback-enrollment")
	}
	if o.serverName != "" {
		args = append(args, "--server-name", o.serverName)
	}
	// A3: a relay installed as a Windows service must still be a relay when the
	// SCM restarts it. A flag omitted here is silently dropped on every
	// service-managed start — the agent comes back up looking healthy and
	// claiming nothing, which reads as a stalled queue rather than as lost
	// configuration.
	// C1: PKCS#11 token inventory must survive an SCM restart too, PIN file
	// path included — dropping it would silently downgrade a configured token
	// inventory to public objects only.
	if o.inventoryPKCS11Module != "" {
		args = append(args, "--inventory-pkcs11-module", o.inventoryPKCS11Module)
		if o.inventoryPKCS11Token != "" {
			args = append(args, "--inventory-pkcs11-token", o.inventoryPKCS11Token)
		}
		if o.inventoryPKCS11PINFile != "" {
			args = append(args, "--inventory-pkcs11-pin-file", o.inventoryPKCS11PINFile)
		}
	}
	// C1: a Windows agent installed as a service is the main consumer of the
	// Windows store inventory, so dropping these on an SCM restart would silence
	// exactly the estate they exist to see.
	if len(o.inventoryWindowsStores) > 0 {
		args = append(args, "--inventory-windows-stores", strings.Join(o.inventoryWindowsStores, ","))
		if o.inventoryWindowsLocation != "" {
			args = append(args, "--inventory-windows-location", o.inventoryWindowsLocation)
		}
	}
	if o.hostExecProfile != "" {
		// D1: without the profile an SCM-restarted agent claims no file/reload
		// deploys and looks perfectly healthy doing it.
		args = append(args, "--host-exec-profile", o.hostExecProfile)
		if o.hostRollbackDir != "" {
			// G1: the predecessor ledger must survive an SCM restart at the exact
			// operator-owned location; otherwise rollback disappears precisely
			// when restart durability is supposed to prove it.
			args = append(args, "--host-rollback-dir", o.hostRollbackDir)
		}
	}
	if o.connectorIsolation != "" && o.connectorIsolation != connector.IsolationWASM {
		// An operator who chose in-process connectors keeps that choice
		// across an SCM restart.
		args = append(args, "--connector-isolation", o.connectorIsolation)
	}
	if o.relayClaim {
		args = append(args, "--relay-claim")
		if o.relayCABundle != "" {
			args = append(args, "--relay-ca-bundle", o.relayCABundle)
		}
		// A190: a restart must not widen what the relay may reach.
		if o.relayEgressAllow != "" {
			args = append(args, "--relay-egress-allow", o.relayEgressAllow)
		}
		// A192: and must keep the failure log where the operator reads it.
		if o.deployFailureLog != "" {
			args = append(args, "--deploy-failure-log", o.deployFailureLog)
		}
		if o.relayPollEvery > 0 {
			args = append(args, "--relay-poll-every", o.relayPollEvery.String())
		}
	}
	// A4: a Windows network relay must keep serving the same dark segment and
	// stable public authority after SCM restart. Dropping any one of these flags
	// either turns the proxy off or makes stock ACME URLs leave the relay path.
	if o.enrollProxyListen != "" {
		args = append(args,
			"--enroll-proxy-listen", o.enrollProxyListen,
			"--enroll-proxy-upstream", o.enrollProxyUpstream,
			"--enroll-proxy-segment", o.enrollProxySegment,
			"--enroll-proxy-public-url", o.enrollProxyPublicURL,
		)
	}
	return args
}

// notKept are the flags that do not go into the service's command line: the one
// about the installation itself, and the values that are secrets, since every
// account can read that command line.
var notKept = []string{"service", "bootstrap-token", "inventory-java-trust-store-password"}

// withGivenFlags adds to args every flag that the person who installs the
// service gave and that args does not carry, so that the service runs with all
// of them.
func withGivenFlags(args []string, given [][2]string) []string {
	for _, f := range given {
		name, value := f[0], f[1]
		if slices.Contains(notKept, name) {
			continue
		}
		carried := slices.ContainsFunc(args, func(a string) bool {
			return a == "--"+name || strings.HasPrefix(a, "--"+name+"=")
		})
		if !carried {
			args = append(args, "--"+name+"="+value)
		}
	}
	return args
}

// argumentValue reads one flag from a command line that is not parsed yet.
func argumentValue(args []string, name, fallback string) string {
	value := fallback
	for i, a := range args {
		if a == "--" {
			break
		}
		if !strings.HasPrefix(a, "-") {
			continue
		}
		flagName, given, found := strings.Cut(strings.TrimLeft(a, "-"), "=")
		switch {
		case flagName != name:
		case found:
			value = given
		case i+1 < len(args):
			value = args[i+1]
		}
	}
	return value
}

// runsAsService says whether the Service Control Manager's arguments are these.
func runsAsService(args []string) bool { return argumentValue(args, "service", "") == "run" }
