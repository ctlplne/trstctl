// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"context"
	"fmt"
	"os"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/agent"
)

// inventoryStep is one start-up inventory scan.
type inventoryStep struct {
	name string
	run  func(context.Context) error
}

// startupInventorySteps lists the start-up inventories the operator enabled.
func startupInventorySteps(o agentOptions, a *agent.Agent, ch agent.ChannelClient) []inventoryStep {
	var steps []inventoryStep
	if len(o.inventoryCertRoots) > 0 {
		steps = append(steps, inventoryStep{"inventory", func(c context.Context) error {
			return reportFilesystemInventory(c, a, ch, o.inventoryCertRoots)
		}})
	}
	if hasTrustStoreInventory(o) {
		steps = append(steps, inventoryStep{"trust-store inventory", func(c context.Context) error {
			return reportTrustStoreInventory(c, a, ch, o)
		}})
	}
	if len(o.inventoryPrivateKeyRoots) > 0 {
		steps = append(steps, inventoryStep{"private-key inventory", func(c context.Context) error {
			return reportPrivateKeyInventory(c, a, ch, o.inventoryPrivateKeyRoots)
		}})
	}
	// P7: MCP client configuration (reports its own failures).
	steps = append(steps, inventoryStep{"MCP inventory", func(c context.Context) error {
		reportMCPInventory(c, a, ch, o.keyPath)
		return nil
	}})
	if o.inventoryK8sSecrets {
		steps = append(steps, inventoryStep{"Kubernetes Secret inventory", func(c context.Context) error {
			return reportKubernetesSecretInventory(c, a, ch, o.inventoryK8sNamespaces)
		}})
	}
	if o.inventoryPKCS11Module != "" {
		// Surfaced, never swallowed: a cgo-free build says it cannot look
		// rather than reporting a clean token estate (epic C1).
		steps = append(steps, inventoryStep{"PKCS#11 inventory", func(c context.Context) error {
			return reportPKCS11Inventory(c, a, ch, o)
		}})
	}
	if len(o.inventoryWindowsStores) > 0 {
		steps = append(steps, inventoryStep{"Windows certificate store inventory", func(c context.Context) error {
			return reportWindowsStoreInventory(c, a, ch, o)
		}})
	}
	return steps
}

// startInventorySteps runs the steps one after another off the start-up path
// (C0417), each under its own scan deadline, and returns a channel closed when
// the sequence ends or ctx is canceled.
func startInventorySteps(ctx context.Context, steps []inventoryStep) <-chan struct{} {
	return startHostCryptoInventory(ctx, func(ctx context.Context) {
		for _, step := range steps {
			if ctx.Err() != nil {
				return
			}
			err := runInventoryReport(ctx, step.run, inventoryRetryDelays)
			if err != nil {
				fmt.Fprintf(os.Stderr, "trstctl-agent: %s report failed: %v\n", step.name, err)
			}
		}
	})
}

// inventoryRetryDelays space out the retries of a report the control plane
// answered Unavailable, for example while another report creates the same
// discovery source.
var inventoryRetryDelays = []time.Duration{2 * time.Second, 5 * time.Second, 10 * time.Second}

// runInventoryReport runs one inventory scan and report, each try under its
// own scan deadline, and repeats it only while the control plane answers
// Unavailable. Any other result, including success, ends it.
func runInventoryReport(ctx context.Context, run func(context.Context) error, delays []time.Duration) error {
	for attempt := 0; ; attempt++ {
		scanCtx, stop := inventoryScanContext(ctx)
		err := run(scanCtx)
		stop()
		if err == nil || attempt >= len(delays) || status.Code(err) != codes.Unavailable || ctx.Err() != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(delays[attempt]):
		}
	}
}
