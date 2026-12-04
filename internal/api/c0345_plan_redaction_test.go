// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/secretmigrate"
)

// TestC0345RedactMigrationPlanDropsHiddenEnvironments proves a run response
// leaves out objects, grants and consumer names in a restricted environment
// the caller is not granted.
func TestC0345RedactMigrationPlanDropsHiddenEnvironments(t *testing.T) {
	plan := secretmigrate.Assessment{
		Project:      "app",
		Environments: []secretmigrate.EnvironmentPlan{{Name: "dev"}, {Name: "prod"}},
		Objects: []secretmigrate.ObjectPlan{
			{Name: "app/dev/DB", Environment: "dev"}, {Name: "app/prod/DB", Environment: "prod", ExistingVersion: 3},
		},
		Permissions: []secretmigrate.PermissionPlan{
			{Subject: "a", Environment: "dev"}, {Subject: "b", Environment: "prod"}, {Subject: "c", Environments: []string{"dev", "prod"}},
		},
		Consumers: []secretmigrate.ConsumerPlan{{Name: "x", Environment: "dev", Secrets: []string{"app/dev/DB", "app/prod/DB"}}, {Name: "y", Environment: "prod"}},
	}
	raw, _ := json.Marshal(plan)
	out, err := redactMigrationPlan(raw, "app", []string{"app/prod/"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "prod") {
		t.Fatalf("hidden environment leaked: %s", out)
	}
	var got secretmigrate.Assessment
	_ = json.Unmarshal(out, &got)
	if len(got.Objects) != 1 || len(got.Permissions) != 1 || len(got.Consumers) != 1 || len(got.Consumers[0].Secrets) != 1 {
		t.Fatalf("unexpected plan: %s", out)
	}
	same, _ := redactMigrationPlan(raw, "app", nil)
	if string(same) != string(raw) {
		t.Fatal("a caller with nothing hidden must see the stored plan")
	}
}
