// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"fmt"
	"log"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/connector"
	connectorwasm "trstctl.com/trstctl/internal/connector/wasm/host"
)

// applyConnectorIsolation sets how this agent runs the shipped connector families. For
// an agent that claims jobs it starts compiling the embedded sandbox module, so the first
// job does not wait for it. The compiled module stays in memory and needs more than 100
// MiB, so an agent without jobs, such as the one on each Kubernetes node, never loads it.
func applyConnectorIsolation(mode string, claimsJobs bool) (<-chan struct{}, error) {
	switch mode {
	case connector.IsolationWASM:
		relay.SetConnectorsInProcess(false)
		if !claimsJobs {
			return nil, nil
		}
		prepared := make(chan struct{})
		go func() {
			defer close(prepared)
			if _, err := connectorwasm.Builtin(); err != nil {
				log.Printf("trstctl-agent: the connector sandbox is unavailable; connector jobs will fail until it loads or the agent runs with --connector-isolation=%s: %v", connector.IsolationInProcessFlag, err)
			}
		}()
		return prepared, nil
	case connector.IsolationInProcessFlag:
		relay.SetConnectorsInProcess(true)
	default:
		return nil, fmt.Errorf("--connector-isolation must be %q or %q, not %q", connector.IsolationWASM, connector.IsolationInProcessFlag, mode)
	}
	return nil, nil
}
