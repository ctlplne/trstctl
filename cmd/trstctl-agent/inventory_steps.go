// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"context"
	"fmt"
	"os"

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
			err := runInventoryReport(ctx, step.run)
			if err != nil {
				fmt.Fprintf(os.Stderr, "trstctl-agent: %s report failed: %v\n", step.name, err)
			}
		}
	})
}

// runInventoryReport runs one inventory scan and report under its own scan deadline. A
// report that the control plane did not take is sent again by the inventoryResender, without
// another scan.
func runInventoryReport(ctx context.Context, run func(context.Context) error) error {
	scanCtx, stop := inventoryScanContext(ctx)
	defer stop()
	return run(scanCtx)
}
