// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"testing"
	"time"
	"trstctl.com/trstctl/internal/store"
)

func TestAgentUpgradeReviewDetectsMaterialChanges(t *testing.T) {
	original := store.AgentUpgradeCampaign{ID: "first", TenantID: "tenant", TargetVersion: "v2", Status: "running", CurrentRing: "canary", UpdatedAt: time.Unix(100, 0)}
	for label, change := range map[string]func(*store.AgentUpgradeCampaign){
		"campaign":     func(c *store.AgentUpgradeCampaign) { c.ID = "other" },
		"tenant":       func(c *store.AgentUpgradeCampaign) { c.TenantID = "other" },
		"state":        func(c *store.AgentUpgradeCampaign) { c.Status = "paused" },
		"current ring": func(c *store.AgentUpgradeCampaign) { c.CurrentRing = "early" },
		"halted ring":  func(c *store.AgentUpgradeCampaign) { c.HaltedAtRing = "early" },
		"dispatch":     func(c *store.AgentUpgradeCampaign) { c.DispatchedRing = "canary" },
		"round":        func(c *store.AgentUpgradeCampaign) { c.DispatchRound++ },
		"update":       func(c *store.AgentUpgradeCampaign) { c.UpdatedAt = c.UpdatedAt.Add(time.Microsecond) },
		"reason":       func(c *store.AgentUpgradeCampaign) { c.Reason = "halt" },
	} {
		c := original
		change(&c)
		if AgentUpgradeReview(c) == AgentUpgradeReview(original) {
			t.Errorf("stale %s has the same review", label)
		}
	}
}
