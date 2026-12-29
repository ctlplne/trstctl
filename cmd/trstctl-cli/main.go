// SPDX-License-Identifier: BUSL-1.1

// Command trstctl-cli is the trstctl command-line interface — a scriptable
// client at parity with the REST API (F11). Configuration comes from flags or
// TRSTCTL_* environment variables, so it drops cleanly into CI.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"trstctl.com/trstctl/internal/cli"
	"trstctl.com/trstctl/internal/netconfine"
	"trstctl.com/trstctl/internal/netsec"
	"trstctl.com/trstctl/internal/trustbundlecmd"
)

func main() {
	// A257-L2: run as the helper that confines a launched command's network
	// (trstctl-cli access agent --confine-network re-runs this binary for it).
	if len(os.Args) > 1 && os.Args[1] == netconfine.HelperArg {
		os.Exit(netconfine.RunHelper(os.Args[2:], os.Stdin, os.Stdout, os.Stderr))
	}
	if len(os.Args) > 1 && os.Args[1] == netconfine.BootstrapArg {
		os.Exit(netconfine.RunBootstrap(os.Args[2:], os.Stdin, os.Stdout, os.Stderr))
	}
	// trust-bundle builds and checks the shipped CA bundle offline (no server,
	// no token); image builds use the same code through internal/trustbundlecmd/trustbundle.
	if len(os.Args) > 1 && os.Args[1] == "trust-bundle" {
		os.Exit(trustbundlecmd.Main(os.Args[2:], trustbundlecmd.Name, os.Stdout, os.Stderr))
	}
	// The runtime distrust list guards the process default transport too (eMudhra, Part 2).
	netsec.HardenProcessDefaults()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	timeout, err := cli.ParseTimeout(os.Getenv("TRSTCTL_TIMEOUT"))
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: TRSTCTL_TIMEOUT: %v\n", err)
		os.Exit(2)
	}
	env := cli.Env{
		Timeout:        timeout,
		Server:         os.Getenv("TRSTCTL_SERVER"),
		Token:          os.Getenv("TRSTCTL_TOKEN"),
		TokenFile:      os.Getenv("TRSTCTL_TOKEN_FILE"),
		Tenant:         os.Getenv("TRSTCTL_TENANT"),
		CAFile:         os.Getenv("TRSTCTL_CA_FILE"),
		IdempotencyKey: os.Getenv("TRSTCTL_IDEMPOTENCY_KEY"),
		NoKeyMemory:    os.Getenv("TRSTCTL_NO_KEY_MEMORY") == "1",
	}
	os.Exit(cli.Run(ctx, os.Args[1:], env, os.Stdin, os.Stdout, os.Stderr))
}
