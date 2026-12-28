// SPDX-License-Identifier: LicenseRef-trstctl-EE

package device

import (
	"context"
	"errors"
	"fmt"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/connector/f5"
)

// Preview reads what the device has for this plan and says what a renewal would
// make, what stays and what is refused. It changes nothing.
func (Relay) Preview(ctx context.Context, ops connector.Ops, units []*f5.Connector, plan connector.HSMPlan, report *connector.HSMReport) []relay.PlanStep {
	sb := connector.NewSandbox(ctx, &job{units: units}, ops)
	var steps []relay.PlanStep
	add := func(name string, err error, detail string) bool {
		step := relay.PlanStep{Name: name, Status: relay.StepOK, Detail: detail}
		if err != nil {
			step.Status, step.Detail = relay.StepFailed, "the device could not be read"
			var said refusal
			if errors.As(err, &said) {
				step.Detail = string(said)
			}
		}
		steps = append(steps, step)
		return err == nil
	}
	all, err := open(ctx, sb, units, plan, report)
	if !add("hsm-device", err, "") {
		return steps
	}
	active := all[0]
	steps[0].Detail = fmt.Sprintf("%s, %s, version %s, %s", active.label(), active.model, active.version,
		map[bool]string{true: "active", false: "standby"}[active.active])
	row, err := qualify(ctx, all, plan)
	detail := ""
	if err == nil {
		switch plan.Storage {
		case connector.KeyStorageOnboardHSM:
			detail = "onboard FIPS card present; " + active.fill(ctx)
		default:
			partition := plan.Partition
			if partition == "" {
				partition = "the first that the device detects (shown as \"auto\")"
			}
			detail = row.Name + " set up; partition " + partition + "; how full it is: not reported. Whether it answers shows when a key is made"
		}
	}
	if !add("hsm", err, detail) {
		return steps
	}
	if len(all) > 1 {
		auto, err := active.autoSync(ctx, plan.DeviceGroup)
		if err == nil {
			err = active.requireInSync(ctx)
		}
		sync := "manual: trstctl synchronizes the whole configuration of the active unit to the group"
		if auto {
			sync = "automatic: trstctl waits for it"
		}
		how := row.PairHow
		if plan.Storage == connector.KeyStorageOnboardHSM {
			how += " Whether the set-up step was done shows only when a key is read in the second card (" + pageSync + ")."
		}
		if !add("hsm-pair", err, fmt.Sprintf("active %s, standby %s, group %s, synchronization %s. %s",
			active.label(), all[1].label(), plan.DeviceGroup, sync, how)) {
			return steps
		}
	}
	slot, err := active.c.ReadSlot(ctx, sb)
	current := "no certificate is bound yet"
	if err == nil && slot.Key != "" {
		var k keyObject
		if k, _, err = active.key(ctx, slot.Key); err == nil {
			where := map[string]string{"fips": "in the FIPS card", "nethsm": "in a network HSM", "normal": "a software key", "password": "a software key"}[k.SecurityType]
			if where == "" {
				where = "place unknown"
			}
			current = "key object " + slot.Key + ", " + where
		}
	}
	if !add("hsm-key-in-service", err, current) {
		return steps
	}
	stays := "the other settings of the profile stay"
	if len(slot.Others) > 0 {
		stays = fmt.Sprintf("the %d other certificate slot(s) of the profile stay as they are", len(slot.Others))
	}
	add("hsm-would-make", nil, fmt.Sprintf("a new %s key in the HSM, a certificate request from the device, and after the certificate was "+
		"installed and the key was read back in the HSM, one profile slot changed; %s. The key never leaves the HSM", plan.Key, stays))
	return steps
}
