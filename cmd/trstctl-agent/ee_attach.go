// SPDX-License-Identifier: BUSL-1.1

//go:build !trstctl_core

package main

import (
	"trstctl.com/trstctl/ee/appliancehsm/device"
	"trstctl.com/trstctl/internal/agent/relay"
)

// The agent carries the Enterprise code for keys in a BIG-IP's HSM. It uses it
// only for a job to which the control plane, by its license, gave a plan.
func init() { relay.AttachApplianceHSM(device.Relay{}) }
